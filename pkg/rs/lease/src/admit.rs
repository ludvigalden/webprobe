//! Admission: one fenced round reaps dead grants, probes the host
//! once and reads the CPU history, then a pure decision answers admit,
//! wait or refuse.

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::Error;
use crate::fence::Fence;
use crate::id::Ulid;
use crate::liveness::{Held, Reap};
use crate::location::{GRANTS, Layout, Ledger};
use crate::probe::{HostProbe, Pressure, Source, Totals, digits, single_line, unreadable};
use crate::record::GrantRecord;
use crate::usage::{UsageEntry, cpu_usage_usec};

/// Admission pauses once the ledger total passes this share of the
/// budget (decision 14).
pub const ADMIT_PERCENT: u64 = 90;
/// After a pause, admission resumes only at or below this share.
pub const RESUME_PERCENT: u64 = 80;
/// The launch-burst window after a grant before the next admission.
pub const SETTLE_MS: u64 = 3_000;
/// Free memory the host must keep beyond the request (decision 12).
pub const GUARD_HEADROOM_BYTES: u64 = 1 << 30;
/// Memory PSI `full avg10` above this, in hundredths of a percent,
/// shuts the gate (decision 12).
pub const PSI_LIMIT_HUNDREDTHS: u32 = 500;

const MIB: u64 = 1 << 20;

/// What a request reserves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    memory_bytes: u64,
    millicores: u64,
}

impl Request {
    /// A reservation of `memory_mib` MiB and `millicores` thousandths
    /// of a core; `None` when either is zero or overflows.
    pub fn new(memory_mib: u64, millicores: u64) -> Option<Self> {
        if memory_mib == 0 || millicores == 0 {
            return None;
        }
        Some(Self {
            memory_bytes: memory_mib.checked_mul(MIB)?,
            millicores,
        })
    }

    pub fn memory_bytes(&self) -> u64 {
        self.memory_bytes
    }

    pub fn millicores(&self) -> u64 {
        self.millicores
    }
}

/// The answer to a request. The set is closed on purpose: a caller
/// that matches it cannot grow a fourth, silent outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Admit,
    Wait(Wait),
    /// `request-will-not-fit`: the reservation alone exceeds the
    /// budget, so waiting can never help.
    Refuse(Refusal),
}

/// Why a request must wait, and the budget line that explains it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Wait {
    /// Every cause that holds, in [`Cause`] declaration order; never
    /// empty.
    pub causes: Vec<Cause>,
    pub line: BudgetLine,
    /// Time left in the post-grant settle window, when settling.
    pub settle_remaining_ms: Option<u64>,
}

/// One reason the gate is shut.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Cause {
    /// Ledger memory plus the request exceeds 20% of effective RAM.
    BudgetMemory,
    /// Ledger CPU plus the request exceeds 40% of effective CPU.
    BudgetCpu,
    /// `MemAvailable` is below the request plus 1 GiB.
    MemAvailable,
    /// Memory PSI `full avg10` is above 5%.
    MemPressure,
    /// The ledger total is above 90% of the budget, or above 80% after
    /// a pause.
    Hysteresis,
    /// A grant was made less than 3 s ago.
    Settle,
    /// No smoothed CPU rate exists yet.
    CpuWarmup,
}

impl Cause {
    /// Every cause, in declaration order.
    pub const ALL: [Cause; 7] = [
        Cause::BudgetMemory,
        Cause::BudgetCpu,
        Cause::MemAvailable,
        Cause::MemPressure,
        Cause::Hysteresis,
        Cause::Settle,
        Cause::CpuWarmup,
    ];

    /// The stable spelling.
    pub fn code(self) -> &'static str {
        match self {
            Cause::BudgetMemory => "budget-memory",
            Cause::BudgetCpu => "budget-cpu",
            Cause::MemAvailable => "mem-available",
            Cause::MemPressure => "mem-pressure",
            Cause::Hysteresis => "hysteresis",
            Cause::Settle => "settle",
            Cause::CpuWarmup => "cpu-warmup",
        }
    }

    /// Whether this cause pauses admission, so that resuming needs the
    /// lower threshold. Settling and warming up are not about load.
    fn pauses(self) -> bool {
        !matches!(self, Cause::Settle | Cause::CpuWarmup)
    }
}

/// A request that can never fit.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Refusal {
    pub request: Request,
    pub budget: Totals,
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        "request-will-not-fit"
    }
}

/// The ledger's current use against the budget, for queue progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BudgetLine {
    pub used: Totals,
    pub budget: Totals,
    pub mem_full_avg10: Pressure,
}

impl BudgetLine {
    /// Memory use as a whole percent of the budget, rounded up so a
    /// share past a threshold never prints as at it.
    pub fn memory_percent(&self) -> u64 {
        share(self.used.memory_bytes, self.budget.memory_bytes)
    }

    /// CPU use as a whole percent of the budget, rounded up.
    pub fn cpu_percent(&self) -> u64 {
        share(self.used.millicores, self.budget.millicores)
    }
}

impl std::fmt::Display for BudgetLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "mem {}% cpu {}% psi-mem {}%",
            self.memory_percent(),
            self.cpu_percent(),
            self.mem_full_avg10
        )
    }
}

fn share(used: u64, budget: u64) -> u64 {
    if budget == 0 {
        return u64::MAX;
    }
    u64::try_from((u128::from(used) * 100).div_ceil(u128::from(budget))).unwrap_or(u64::MAX)
}

/// Where the CPU history came from in a round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum History {
    /// The latest entry was usable as it stood.
    Fresh(UsageEntry),
    /// The round sampled the parent cgroup and appended this entry.
    Appended(UsageEntry),
}

/// One admission round's result.
#[derive(Debug)]
#[non_exhaustive]
pub struct Round {
    pub decision: Decision,
    /// The pause state the caller carries into its next round.
    pub paused: bool,
    /// Grants whose holders were proved dead and revoked this round.
    pub reaped: usize,
    pub history: History,
    pub probe: HostProbe,
}

/// One live grant as admission counts it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Counted {
    reserved: Totals,
    observed_memory_bytes: Option<u64>,
    observed_millicores: Option<u64>,
    created_at_ms: u64,
}

/// Everything the decision reads; it reads nothing else.
pub(crate) struct Input<'a> {
    budget: Totals,
    mem_available_bytes: u64,
    mem_full_avg10: Pressure,
    grants: &'a [Counted],
    /// The parent cgroup's smoothed CPU; `None` while warming up.
    parent_millicores: Option<u64>,
    request: Request,
    paused: bool,
    now_ms: u64,
}

/// The pure admission decision and the pause state after it.
pub(crate) fn decide(i: &Input<'_>) -> (Decision, bool) {
    let b = i.budget;
    let r = i.request;
    if r.memory_bytes > b.memory_bytes || r.millicores > b.millicores {
        let refusal = Refusal {
            request: r,
            budget: b,
        };
        return (Decision::Refuse(refusal), i.paused);
    }
    let memory: u128 = i
        .grants
        .iter()
        .map(|g| {
            u128::from(
                g.reserved
                    .memory_bytes
                    .max(g.observed_memory_bytes.unwrap_or(0)),
            )
        })
        .sum();
    let grant_cpu: u128 = i
        .grants
        .iter()
        .map(|g| {
            u128::from(
                g.reserved
                    .millicores
                    .max(g.observed_millicores.unwrap_or(0)),
            )
        })
        .sum();
    // The parent's smoothed rate covers everything in the slice,
    // including unreserved work, so it can only raise the total.
    let cpu = grant_cpu.max(u128::from(i.parent_millicores.unwrap_or(0)));

    let mut causes = Vec::new();
    if memory + u128::from(r.memory_bytes) > u128::from(b.memory_bytes) {
        causes.push(Cause::BudgetMemory);
    }
    if cpu + u128::from(r.millicores) > u128::from(b.millicores) {
        causes.push(Cause::BudgetCpu);
    }
    if u128::from(i.mem_available_bytes)
        < u128::from(r.memory_bytes) + u128::from(GUARD_HEADROOM_BYTES)
    {
        causes.push(Cause::MemAvailable);
    }
    if i.mem_full_avg10.hundredths() > PSI_LIMIT_HUNDREDTHS {
        causes.push(Cause::MemPressure);
    }
    let pct = u128::from(if i.paused {
        RESUME_PERCENT
    } else {
        ADMIT_PERCENT
    });
    if memory * 100 > u128::from(b.memory_bytes) * pct || cpu * 100 > u128::from(b.millicores) * pct
    {
        causes.push(Cause::Hysteresis);
    }
    let settle_end = i
        .grants
        .iter()
        .map(|g| u128::from(g.created_at_ms) + u128::from(SETTLE_MS))
        .max();
    // A clock behind the newest grant counts as still settling.
    let settle_remaining_ms = settle_end
        .filter(|end| u128::from(i.now_ms) < *end)
        .map(|end| u64::try_from(end - u128::from(i.now_ms)).unwrap_or(u64::MAX));
    if settle_remaining_ms.is_some() {
        causes.push(Cause::Settle);
    }
    if i.parent_millicores.is_none() {
        causes.push(Cause::CpuWarmup);
    }
    if causes.is_empty() {
        return (Decision::Admit, false);
    }
    let paused = i.paused || causes.iter().any(|c| c.pauses());
    let clamp = |v: u128| u64::try_from(v).unwrap_or(u64::MAX);
    let line = BudgetLine {
        used: Totals {
            memory_bytes: clamp(memory),
            millicores: clamp(cpu),
        },
        budget: b,
        mem_full_avg10: i.mem_full_avg10,
    };
    let pending = Wait {
        causes,
        line,
        settle_remaining_ms,
    };
    (Decision::Wait(pending), paused)
}

impl Ledger {
    /// One admission round for `request` at `now_ms`, under the fence
    /// with one host probe. `cpu_stat` is the parent cgroup's
    /// `cpu.stat`, read only when the history must be sampled.
    /// `paused` is the state the previous round returned.
    pub fn admit_round(
        &self,
        source: &Source,
        cpu_stat: &Path,
        request: Request,
        paused: bool,
        now_ms: u64,
    ) -> Result<Round, Error> {
        self.fence_probed("admit", source, |f, probe| {
            let (live, reaped) = f.live_grants()?;
            let mut counted = Vec::with_capacity(live.len());
            for g in &live {
                let peak = match &g.cgroup_path {
                    Some(rel) => Some(memory_peak(source, rel)?),
                    None => None,
                };
                let recorded = g.observed_mem_peak_mib.map(|m| m.saturating_mul(MIB));
                counted.push(Counted {
                    reserved: Totals {
                        memory_bytes: g.reservation_mem_mib.saturating_mul(MIB),
                        millicores: g.reservation_millicores,
                    },
                    observed_memory_bytes: peak.max(recorded),
                    observed_millicores: g.observed_cpu_millicores_smoothed,
                    created_at_ms: g.created_at_ms,
                });
            }
            let (entry, history) = match f.usage_latest()? {
                Some(entry) if entry.usable(now_ms) => (entry, History::Fresh(entry)),
                previous => {
                    let usage = cpu_usage_usec(cpu_stat)?;
                    let entry = match previous {
                        Some(prev) => prev.next(now_ms, usage),
                        None => UsageEntry::first(now_ms, usage),
                    };
                    f.append_usage(&entry)?;
                    (entry, History::Appended(entry))
                }
            };
            let a = &probe.admission;
            let (decision, paused) = decide(&Input {
                budget: a.budget,
                mem_available_bytes: a.mem_available_bytes,
                mem_full_avg10: a.mem_full_avg10,
                grants: &counted,
                parent_millicores: entry.ewma_millicores,
                request,
                paused,
                now_ms,
            });
            drop(reaped.locks);
            Ok(Round {
                decision,
                paused,
                reaped: reaped.count,
                history,
                probe: probe.clone(),
            })
        })
    }
}

/// The locks of grants reaped in a round; the files stay on disk.
pub(crate) struct Reaped {
    count: usize,
    locks: Vec<Held>,
}

impl Fence<'_> {
    /// Every live grant record, of every user, in file-name order. A
    /// grant whose holder is proved dead is revoked and left out; any
    /// entry that is not a grant file, lock or marker is refused.
    pub(crate) fn live_grants(&mut self) -> Result<(Vec<GrantRecord>, Reaped), Error> {
        let root = self.ledger.root().to_path_buf();
        let (dir, prefix) = match self.ledger.layout() {
            Layout::Nested => (root.join(GRANTS), ""),
            Layout::Flat => (root.clone(), "grant-"),
        };
        let mut names = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|why| Error::Io {
            path: dir.clone(),
            why,
        })? {
            let entry = entry.map_err(|why| Error::Io {
                path: dir.clone(),
                why,
            })?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(stray(&entry.path(), "a non-UTF-8 name"));
            };
            if !name.starts_with(prefix) {
                continue;
            }
            if let Some(stem) = name.strip_suffix(".json") {
                names.push(stem.to_string());
            } else if !(name.ends_with(".lock") || name.ends_with(".revoked")) {
                return Err(stray(&entry.path(), "not a grant record, lock or marker"));
            }
        }
        names.sort();
        let mut live = Vec::new();
        let mut reaped = Reaped {
            count: 0,
            locks: Vec::new(),
        };
        for stem in names {
            let record = dir.join(format!("{stem}.json"));
            let (uid, id) = grant_name(&record, &stem, prefix)?;
            let lock = dir.join(format!("{stem}.lock"));
            let marker = dir.join(format!("{stem}.revoked"));
            match self.reap_at(&record, lock, Some(&marker))? {
                Reap::Live => {}
                Reap::Absent => continue,
                Reap::Reaped { lock, .. } => {
                    reaped.count += 1;
                    reaped.locks.push(lock);
                    continue;
                }
            }
            let bytes = fs::read(&record).map_err(|why| Error::Io {
                path: record.clone(),
                why,
            })?;
            let grant = GrantRecord::parse(&record, &bytes)?;
            if grant.id != id || uid.is_some_and(|u| u != grant.uid) {
                return Err(Error::RecordInvalid {
                    path: record,
                    why: format!("the record names grant {} of uid {}", grant.id, grant.uid),
                });
            }
            live.push(grant);
        }
        Ok((live, reaped))
    }
}

fn stray(path: &Path, why: &str) -> Error {
    Error::RecordInvalid {
        path: path.to_path_buf(),
        why: format!("unexpected entry among grants: {why}"),
    }
}

/// The id, and under a flat layout the uid, a grant file name carries.
fn grant_name(path: &Path, stem: &str, prefix: &str) -> Result<(Option<u32>, Ulid), Error> {
    let rest = &stem[prefix.len()..];
    let (uid, id) = if prefix.is_empty() {
        (None, rest)
    } else {
        let (uid, id) = rest
            .split_once('-')
            .ok_or_else(|| stray(path, "no uid in a flat grant name"))?;
        let uid = digits(path, uid)
            .ok()
            .and_then(|u| u32::try_from(u).ok())
            .ok_or_else(|| stray(path, "a malformed uid"))?;
        (Some(uid), id)
    };
    let id = id
        .parse::<Ulid>()
        .map_err(|why| stray(path, &format!("the name is not a grant id: {why}")))?;
    Ok((uid, id))
}

/// A grant scope's `memory.peak` in bytes. `rel` is the scope's
/// cgroup-v2 path below the hierarchy root, as `/proc/<pid>/cgroup`
/// prints it.
fn memory_peak(source: &Source, rel: &str) -> Result<u64, Error> {
    let root: PathBuf = match source {
        Source::Proc(roots) => roots.cgroup.clone(),
        #[cfg(target_os = "macos")]
        Source::Darwin => {
            return Err(unreadable(
                Path::new(rel),
                "no darwin source for a grant's memory peak",
            ));
        }
    };
    let mut dir = root;
    let below = rel.strip_prefix('/').unwrap_or(rel);
    for part in below.split('/') {
        let plain = matches!(
            Path::new(part).components().collect::<Vec<_>>()[..],
            [Component::Normal(_)]
        );
        if !plain {
            return Err(unreadable(
                Path::new(rel),
                "a grant's cgroup path has a non-plain component",
            ));
        }
        dir.push(part);
    }
    let path = dir.join("memory.peak");
    digits(&path, &single_line(&path)?)
}
