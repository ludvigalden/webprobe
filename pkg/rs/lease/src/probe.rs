//! The host probe: totals, enclosing cgroup limits, memory availability
//! and pressure, taken once per fence round. An input it cannot read or
//! parse refuses as `probe-unreadable`, naming the file; never a zero.
//! The cgroup limits are read from the unified hierarchy, or from the
//! `memory` and `cpu` hierarchies of a host that mounts cgroup v1.

#[cfg(target_os = "macos")]
mod darwin;

use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::Error;
use crate::fence::Fence;
use crate::location::Ledger;

/// The budget's default share of effective RAM, in percent (decision 12).
pub const BUDGET_MEMORY_PERCENT: u64 = 20;
/// The budget's default share of effective CPU, in percent (decision 12).
pub const BUDGET_CPU_PERCENT: u64 = 40;

/// Overrides [`BUDGET_CPU_PERCENT`] for a single-tenant host, such as a
/// CI runner, where webprobe's browsers are the work: a whole number of
/// percent from 1 to 100.
pub const ENV_BUDGET_CPU_PERCENT: &str = "WEBPROBE_BUDGET_CPU_PERCENT";
/// Overrides [`BUDGET_MEMORY_PERCENT`] the same way.
pub const ENV_BUDGET_MEMORY_PERCENT: &str = "WEBPROBE_BUDGET_MEMORY_PERCENT";

/// The shares of effective RAM and CPU the budget takes, in percent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Shares {
    pub memory_percent: u64,
    pub cpu_percent: u64,
}

impl Shares {
    /// The defaults of decision 12.
    pub const DEFAULT: Shares = Shares {
        memory_percent: BUDGET_MEMORY_PERCENT,
        cpu_percent: BUDGET_CPU_PERCENT,
    };

    /// The defaults, each replaced by its override variable when set. A
    /// set value that is not a whole number from 1 to 100 refuses as
    /// `budget-override-invalid`; it never falls back to the default.
    pub fn from_env() -> Result<Self, Error> {
        Ok(Shares {
            memory_percent: share(ENV_BUDGET_MEMORY_PERCENT, BUDGET_MEMORY_PERCENT)?,
            cpu_percent: share(ENV_BUDGET_CPU_PERCENT, BUDGET_CPU_PERCENT)?,
        })
    }
}

fn share(var: &'static str, default: u64) -> Result<u64, Error> {
    let Some(raw) = std::env::var_os(var) else {
        return Ok(default);
    };
    raw.to_str()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| (1..=100).contains(n))
        .ok_or_else(|| Error::BudgetOverrideInvalid {
            var,
            value: raw.to_string_lossy().into_owned(),
        })
}

/// Larger than any real proc or cgroup file the probe reads; a bigger
/// one is refused before it is buffered.
const READ_CAP: u64 = 64 * 1024;

/// Where a probe reads from.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Source {
    /// A `/proc`- and cgroup-v2-shaped pair of trees.
    Proc(ProcRoots),
    /// The darwin host, through sysctl.
    #[cfg(target_os = "macos")]
    Darwin,
}

impl Source {
    /// This host's real source.
    pub fn host() -> Self {
        #[cfg(target_os = "macos")]
        {
            Source::Darwin
        }
        #[cfg(not(target_os = "macos"))]
        {
            Source::Proc(ProcRoots::host())
        }
    }
}

/// The controllers enforcement needs on a cgroup v1 host, each a
/// directory under the cgroup root: limits live in `memory` and `cpu`,
/// CPU time in `cpuacct`.
pub(crate) const LEGACY_CONTROLLERS: [&str; 3] = ["memory", "cpu", "cpuacct"];

/// The file holding a v1 cgroup's cumulative CPU time, in nanoseconds.
pub(crate) const LEGACY_CPU_USAGE: &str = "cpuacct.usage";

/// A limit at or above this reads as "no limit" on cgroup v1, which
/// prints its page-counter maximum where v2 prints `max`.
const LEGACY_UNLIMITED: u64 = 1 << 62;

/// How a host lays out its cgroups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Hierarchy {
    /// cgroup v2: one tree with every controller.
    Unified,
    /// cgroup v1: one tree per controller, each under its own
    /// directory of the cgroup root.
    Legacy,
}

/// The two roots a Linux-shaped probe reads; fixtures point them at
/// synthetic trees.
#[derive(Clone, Debug)]
pub struct ProcRoots {
    pub(crate) proc: PathBuf,
    pub(crate) cgroup: PathBuf,
}

impl ProcRoots {
    /// `/proc` and `/sys/fs/cgroup`.
    pub fn host() -> Self {
        Self::at("/proc", "/sys/fs/cgroup")
    }

    /// Explicit roots.
    pub fn at(proc: impl Into<PathBuf>, cgroup: impl Into<PathBuf>) -> Self {
        Self {
            proc: proc.into(),
            cgroup: cgroup.into(),
        }
    }

    /// The cgroup root this source reads: the cgroup-v2 hierarchy
    /// root, or on a v1 host the directory holding one tree per
    /// controller.
    pub fn cgroup_root(&self) -> &Path {
        &self.cgroup
    }

    /// Which layout the cgroup root has. A root with `cgroup.controllers`
    /// is unified, whatever else is mounted beside it; without it, a root
    /// holding the `memory`, `cpu` and `cpuacct` trees is legacy. Any
    /// other root reads as unified, where the missing file is refused.
    pub fn hierarchy(&self) -> Hierarchy {
        let unified = self.cgroup.join("cgroup.controllers").is_file();
        let legacy = LEGACY_CONTROLLERS
            .iter()
            .all(|controller| self.cgroup.join(controller).is_dir());
        if !unified && legacy {
            Hierarchy::Legacy
        } else {
            Hierarchy::Unified
        }
    }
}

/// A pressure reading in hundredths of a percent, exactly as the kernel
/// prints it (`0.35` is 35).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pressure(u32);

impl Pressure {
    /// The reading in hundredths of a percent.
    pub fn hundredths(self) -> u32 {
        self.0
    }
}

impl std::fmt::Display for Pressure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{:02}", self.0 / 100, self.0 % 100)
    }
}

/// A memory and CPU quantity pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Totals {
    pub memory_bytes: u64,
    pub millicores: u64,
}

/// One cgroup on the path from the hierarchy root to the probing
/// cgroup, with its limits; `None` is the literal `max`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CgroupLimit {
    /// The cgroup's path below the hierarchy root, without a leading `/`.
    pub path: String,
    pub memory_max: Option<u64>,
    pub millicores_max: Option<u64>,
}

/// Everything admission may use.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Admission {
    /// `MemTotal` and the affinity CPU count.
    pub host: Totals,
    /// The host totals capped by the tightest enclosing cgroup limits.
    pub effective: Totals,
    /// [`HostProbe::shares`] of effective RAM and CPU: 20% and 40%
    /// unless overridden.
    pub budget: Totals,
    pub mem_available_bytes: u64,
    /// Memory PSI `full avg10`.
    pub mem_full_avg10: Pressure,
}

/// Readings carried for reporting only; none feeds admission.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Reported {
    /// CPU PSI `some avg60`.
    pub cpu_some_avg60: Pressure,
}

/// One complete probe.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostProbe {
    pub admission: Admission,
    pub reported: Reported,
    /// The shares the budget was taken at: the defaults or their
    /// overrides.
    pub shares: Shares,
    /// Every cgroup from the hierarchy root's child down to the probing
    /// cgroup itself, outermost first.
    pub cgroups: Vec<CgroupLimit>,
}

impl Ledger {
    /// Runs `body` under the fence with exactly one host probe taken
    /// after the fence is held. An unreadable probe refuses and `body`
    /// never runs.
    pub fn fence_probed<T>(
        &self,
        label: &'static str,
        source: &Source,
        body: impl FnOnce(&mut Fence<'_>, &HostProbe) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.fence(label, |f| {
            let probe = probe_host(source)?;
            body(f, &probe)
        })
    }
}

/// One host probe taken without the fence, for a caller that only
/// reads the budget and decides nothing in the ledger from it. An
/// unreadable input refuses as `probe-unreadable`, never a zero.
pub fn probe_host(source: &Source) -> Result<HostProbe, Error> {
    match source {
        Source::Proc(roots) => probe_proc(roots),
        #[cfg(target_os = "macos")]
        Source::Darwin => darwin::probe_darwin(),
    }
}

fn probe_proc(roots: &ProcRoots) -> Result<HostProbe, Error> {
    let shares = Shares::from_env()?;
    let meminfo = roots.proc.join("meminfo");
    let (mem_total_kib, mem_available_kib) = meminfo_fields(&meminfo)?;
    let status = roots.proc.join("self/status");
    let cpus = affinity_count(&status)?;
    let memory_psi = roots.proc.join("pressure/memory");
    let mem_full_avg10 = pressure_field(&memory_psi, "full", "avg10")?;
    let cpu_psi = roots.proc.join("pressure/cpu");
    let cpu_some_avg60 = pressure_field(&cpu_psi, "some", "avg60")?;
    let self_cgroup = roots.proc.join("self/cgroup");
    let cgroups = match roots.hierarchy() {
        Hierarchy::Unified => ancestor_limits(&roots.cgroup, &cgroup_path(&self_cgroup)?)?,
        Hierarchy::Legacy => legacy_ancestor_limits(&roots.cgroup, &self_cgroup)?,
    };

    let host = Totals {
        memory_bytes: kib_to_bytes(&meminfo, mem_total_kib)?,
        millicores: cpus.checked_mul(1000).ok_or_else(|| {
            unreadable(&status, format!("{cpus} cpus overflow a millicore count"))
        })?,
    };
    let mem_available_bytes = kib_to_bytes(&meminfo, mem_available_kib)?;
    let effective = Totals {
        memory_bytes: cgroups
            .iter()
            .filter_map(|c| c.memory_max)
            .fold(host.memory_bytes, u64::min),
        millicores: cgroups
            .iter()
            .filter_map(|c| c.millicores_max)
            .fold(host.millicores, u64::min),
    };
    let budget = Totals {
        memory_bytes: percent(effective.memory_bytes, shares.memory_percent),
        millicores: percent(effective.millicores, shares.cpu_percent),
    };
    Ok(HostProbe {
        admission: Admission {
            host,
            effective,
            budget,
            mem_available_bytes,
            mem_full_avg10,
        },
        reported: Reported { cpu_some_avg60 },
        shares,
        cgroups,
    })
}

/// Integer share, rounded down so a budget is never overstated.
fn percent(value: u64, pct: u64) -> u64 {
    (u128::from(value) * u128::from(pct) / 100) as u64
}

fn kib_to_bytes(path: &Path, kib: u64) -> Result<u64, Error> {
    kib.checked_mul(1024)
        .ok_or_else(|| unreadable(path, format!("{kib} kB overflows a byte count")))
}

pub(crate) fn unreadable(path: &Path, why: impl Into<String>) -> Error {
    Error::ProbeUnreadable {
        path: path.to_path_buf(),
        why: why.into(),
    }
}

/// Reads a whole small file as UTF-8, refusing one past [`READ_CAP`].
pub(crate) fn read_capped(path: &Path) -> Result<String, Error> {
    let file = File::open(path).map_err(|e| unreadable(path, e.to_string()))?;
    let mut bytes = Vec::new();
    file.take(READ_CAP + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| unreadable(path, e.to_string()))?;
    if bytes.len() as u64 > READ_CAP {
        return Err(unreadable(path, format!("larger than {READ_CAP} bytes")));
    }
    String::from_utf8(bytes).map_err(|_| unreadable(path, "not UTF-8"))
}

/// The one value of a single-line file, with at most a final newline.
pub(crate) fn single_line(path: &Path) -> Result<String, Error> {
    let text = read_capped(path)?;
    let line = text.strip_suffix('\n').unwrap_or(&text);
    if line.is_empty() || line.contains(['\n', '\r']) || line.trim() != line {
        return Err(unreadable(
            path,
            format!("expected one value, got {text:?}"),
        ));
    }
    Ok(line.to_string())
}

pub(crate) fn digits(path: &Path, word: &str) -> Result<u64, Error> {
    if word.is_empty() || !word.bytes().all(|b| b.is_ascii_digit()) {
        return Err(unreadable(
            path,
            format!("{word:?} is not a decimal integer"),
        ));
    }
    word.parse::<u64>()
        .map_err(|_| unreadable(path, format!("{word:?} overflows")))
}

/// `MemTotal` and `MemAvailable` in kB. Every line must be
/// `Name: <digits>[ kB]`, each name at most once: a file that does not
/// look like meminfo is refused whole rather than half-trusted.
fn meminfo_fields(path: &Path) -> Result<(u64, u64), Error> {
    let text = read_capped(path)?;
    let mut total = None;
    let mut available = None;
    let mut names = std::collections::BTreeSet::new();
    for (n, line) in text.lines().enumerate() {
        let at = |why: String| unreadable(path, format!("line {}: {why}", n + 1));
        let Some((name, rest)) = line.split_once(':') else {
            return Err(at(format!("no `:` in {line:?}")));
        };
        let name_ok = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'(' || b == b')');
        if !name_ok {
            return Err(at(format!("bad field name {name:?}")));
        }
        if !names.insert(name) {
            return Err(at(format!("{name} appears twice")));
        }
        let mut words = rest.split_whitespace();
        let value = digits(path, words.next().unwrap_or(""))?;
        let unit = words.next();
        if words.next().is_some() || unit.is_some_and(|u| u != "kB") {
            return Err(at(format!("bad value {rest:?}")));
        }
        let slot = match name {
            "MemTotal" => &mut total,
            "MemAvailable" => &mut available,
            _ => continue,
        };
        if unit != Some("kB") {
            return Err(at(format!("{name} carries no kB unit")));
        }
        *slot = Some(value);
    }
    match (total, available) {
        (Some(t), Some(a)) if t > 0 => Ok((t, a)),
        (Some(_), Some(_)) => Err(unreadable(path, "MemTotal is zero")),
        (None, _) => Err(unreadable(path, "no MemTotal line")),
        (_, None) => Err(unreadable(path, "no MemAvailable line")),
    }
}

/// The CPU count of the `Cpus_allowed_list` affinity line.
fn affinity_count(path: &Path) -> Result<u64, Error> {
    let text = read_capped(path)?;
    let mut lists = text
        .lines()
        .filter_map(|l| l.strip_prefix("Cpus_allowed_list:"));
    let (Some(list), None) = (lists.next(), lists.next()) else {
        return Err(unreadable(
            path,
            "expected exactly one Cpus_allowed_list line",
        ));
    };
    let list = list.trim();
    let mut count = 0u64;
    let mut last: Option<u64> = None;
    for range in list.split(',') {
        let (lo, hi) = match range.split_once('-') {
            Some((lo, hi)) => (digits(path, lo)?, digits(path, hi)?),
            None => {
                let one = digits(path, range)?;
                (one, one)
            }
        };
        // Ascending and disjoint, as the kernel prints it; anything
        // else could double-count.
        if hi < lo || last.is_some_and(|l| lo <= l) {
            return Err(unreadable(path, format!("malformed cpu list {list:?}")));
        }
        last = Some(hi);
        count += hi - lo + 1;
    }
    Ok(count)
}

/// One `key=value` of one PSI line, parsed as exact hundredths.
fn pressure_field(path: &Path, line: &str, key: &str) -> Result<Pressure, Error> {
    let text = read_capped(path)?;
    let mut lines = text
        .lines()
        .filter(|l| l.split_whitespace().next() == Some(line));
    let (Some(found), None) = (lines.next(), lines.next()) else {
        return Err(unreadable(
            path,
            format!("expected exactly one `{line}` line"),
        ));
    };
    let mut values = found
        .split_whitespace()
        .skip(1)
        .filter_map(|w| w.strip_prefix(key).and_then(|r| r.strip_prefix('=')));
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(unreadable(
            path,
            format!("expected exactly one `{key}=` in `{line}`"),
        ));
    };
    let bad = || unreadable(path, format!("`{line} {key}={value}` is not a percentage"));
    let (whole, frac) = value.split_once('.').ok_or_else(bad)?;
    if frac.len() != 2 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let whole = digits(path, whole)?;
    let hundredths = whole
        .checked_mul(100)
        .and_then(|w| w.checked_add(digits(path, frac).ok()?))
        .filter(|h| *h <= 10_000)
        .ok_or_else(bad)?;
    Ok(Pressure(hundredths as u32))
}

/// The probing process's cgroup-v2 path, as normal components below
/// the hierarchy root. A host without the unified `0::` line is refused.
pub(crate) fn cgroup_path(path: &Path) -> Result<Vec<String>, Error> {
    let text = read_capped(path)?;
    let mut unified = text.lines().filter_map(|l| l.strip_prefix("0::"));
    let (Some(rel), None) = (unified.next(), unified.next()) else {
        return Err(unreadable(
            path,
            "expected exactly one cgroup v2 `0::` line",
        ));
    };
    plain_parts(path, rel)
}

/// The probing process's path in one cgroup v1 controller's hierarchy,
/// from the `N:controllers:path` line that names the controller.
pub(crate) fn legacy_cgroup_path(path: &Path, controller: &str) -> Result<Vec<String>, Error> {
    let text = read_capped(path)?;
    let mut found = text.lines().filter_map(|line| {
        let mut fields = line.splitn(3, ':');
        let (_, controllers, rel) = (fields.next()?, fields.next()?, fields.next()?);
        controllers
            .split(',')
            .any(|c| c == controller)
            .then_some(rel)
    });
    let (Some(rel), None) = (found.next(), found.next()) else {
        return Err(unreadable(
            path,
            format!("expected exactly one cgroup v1 line for the {controller} controller"),
        ));
    };
    plain_parts(path, rel)
}

/// The cgroup of process `pid` as a grant records one: its path below
/// the cgroup root, with a leading `/`. On a cgroup v1 host that is its
/// path in the `memory` hierarchy, below `/memory`.
pub fn pid_cgroup(roots: &ProcRoots, pid: u32) -> Result<String, Error> {
    let path = roots.proc.join(pid.to_string()).join("cgroup");
    let parts = match roots.hierarchy() {
        Hierarchy::Unified => cgroup_path(&path)?,
        Hierarchy::Legacy => {
            let mut parts = vec!["memory".to_string()];
            parts.extend(legacy_cgroup_path(&path, "memory")?);
            parts
        }
    };
    Ok(format!("/{}", parts.join("/")))
}

/// An absolute cgroup path as its plain components.
fn plain_parts(path: &Path, rel: &str) -> Result<Vec<String>, Error> {
    let Some(below) = rel.strip_prefix('/') else {
        return Err(unreadable(path, format!("{rel:?} is not absolute")));
    };
    if below.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts = Vec::new();
    for part in below.split('/') {
        // Only plain names: `..` or an empty segment could walk the
        // probe outside the cgroup tree.
        let plain = matches!(
            Path::new(part).components().collect::<Vec<_>>()[..],
            [Component::Normal(_)]
        );
        if !plain || part.contains(['\\', '\0']) {
            return Err(unreadable(
                path,
                format!("{rel:?} has a non-plain component"),
            ));
        }
        parts.push(part.to_string());
    }
    Ok(parts)
}

/// `memory.max` and `cpu.max` of every cgroup from the root's child to
/// the leaf. Each file is required: a limit that cannot be read is not
/// an absent limit.
fn ancestor_limits(root: &Path, leaf: &[String]) -> Result<Vec<CgroupLimit>, Error> {
    let mut out = Vec::with_capacity(leaf.len());
    let mut dir = root.to_path_buf();
    for (depth, part) in leaf.iter().enumerate() {
        dir.push(part);
        let memory = dir.join("memory.max");
        let cpu = dir.join("cpu.max");
        out.push(CgroupLimit {
            path: leaf[..=depth].join("/"),
            memory_max: memory_max(&memory)?,
            millicores_max: cpu_max(&cpu)?,
        });
    }
    Ok(out)
}

/// The same limits on a cgroup v1 host: `memory.limit_in_bytes` down
/// the process's path in the `memory` hierarchy, and the CFS quota down
/// its path in the `cpu` hierarchy. Each entry names its hierarchy.
fn legacy_ancestor_limits(root: &Path, self_cgroup: &Path) -> Result<Vec<CgroupLimit>, Error> {
    let mut out = Vec::new();
    let mut dir = root.join("memory");
    let leaf = legacy_cgroup_path(self_cgroup, "memory")?;
    for (depth, part) in leaf.iter().enumerate() {
        dir.push(part);
        out.push(CgroupLimit {
            path: format!("memory/{}", leaf[..=depth].join("/")),
            memory_max: legacy_memory_limit(&dir.join("memory.limit_in_bytes"))?,
            millicores_max: None,
        });
    }
    let mut dir = root.join("cpu");
    let leaf = legacy_cgroup_path(self_cgroup, "cpu")?;
    for (depth, part) in leaf.iter().enumerate() {
        dir.push(part);
        out.push(CgroupLimit {
            path: format!("cpu/{}", leaf[..=depth].join("/")),
            memory_max: None,
            millicores_max: legacy_cpu_quota(&dir)?,
        });
    }
    Ok(out)
}

/// `memory.limit_in_bytes`; the kernel's "no limit" value is `None`.
pub(crate) fn legacy_memory_limit(path: &Path) -> Result<Option<u64>, Error> {
    let bytes = digits(path, &single_line(path)?)?;
    Ok((bytes < LEGACY_UNLIMITED).then_some(bytes))
}

/// A v1 cgroup's CFS quota as millicores, rounded down; a quota of
/// `-1` is no limit.
pub(crate) fn legacy_cpu_quota(dir: &Path) -> Result<Option<u64>, Error> {
    let period_file = dir.join("cpu.cfs_period_us");
    let period = digits(&period_file, &single_line(&period_file)?)?;
    if period == 0 {
        return Err(unreadable(&period_file, "the period is zero"));
    }
    let quota_file = dir.join("cpu.cfs_quota_us");
    let quota = single_line(&quota_file)?;
    if quota == "-1" {
        return Ok(None);
    }
    let quota = digits(&quota_file, &quota)?;
    Ok(Some(
        (u128::from(quota) * 1000 / u128::from(period)).min(u128::from(u64::MAX)) as u64,
    ))
}

pub(crate) fn memory_max(path: &Path) -> Result<Option<u64>, Error> {
    let value = single_line(path)?;
    if value == "max" {
        return Ok(None);
    }
    digits(path, &value).map(Some)
}

/// `cpu.max` as millicores, rounded down: `<quota|max> <period>`.
pub(crate) fn cpu_max(path: &Path) -> Result<Option<u64>, Error> {
    let value = single_line(path)?;
    let [quota, period] = value.split(' ').collect::<Vec<_>>()[..] else {
        return Err(unreadable(
            path,
            format!("{value:?} is not `<quota> <period>`"),
        ));
    };
    let period = digits(path, period)?;
    if period == 0 {
        return Err(unreadable(path, "the period is zero"));
    }
    if quota == "max" {
        return Ok(None);
    }
    let quota = digits(path, quota)?;
    Ok(Some(
        (u128::from(quota) * 1000 / u128::from(period)).min(u128::from(u64::MAX)) as u64,
    ))
}

/// A cgroup's peak memory in bytes: `memory.peak`, on cgroup v1
/// `memory.max_usage_in_bytes`, or on a v2 kernel without a peak
/// `memory.current − inactive_file`. A cgroup that is gone, or a peak
/// file that exists but cannot be read, refuses.
pub(crate) fn memory_peak_of(dir: &Path) -> Result<u64, Error> {
    let peak = dir.join("memory.peak");
    if !dir.is_dir() {
        return Err(unreadable(&peak, "the cgroup does not exist"));
    }
    match std::fs::symlink_metadata(&peak) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return digits(&peak, &single_line(&peak)?),
    }
    let legacy_peak = dir.join("memory.max_usage_in_bytes");
    match std::fs::symlink_metadata(&legacy_peak) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return digits(&legacy_peak, &single_line(&legacy_peak)?),
    }
    let current_path = dir.join("memory.current");
    let current = digits(&current_path, &single_line(&current_path)?)?;
    let stat = dir.join("memory.stat");
    let text = read_capped(&stat)?;
    let mut found = text
        .lines()
        .filter_map(|l| l.strip_prefix("inactive_file "));
    let (Some(inactive), None) = (found.next(), found.next()) else {
        return Err(unreadable(&stat, "expected exactly one inactive_file line"));
    };
    let inactive = digits(&stat, inactive)?;
    Ok(current.saturating_sub(inactive))
}
