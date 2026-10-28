//! Admission: one fenced round reaps dead grants, probes the host
//! once and reads the CPU history, then a pure decision answers admit,
//! wait or refuse.

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::Error;
use crate::cgroup::reclaim_scope;
use crate::fence::Fence;
use crate::id::{Ulid, now_ms};
use crate::liveness::{Held, Reap};
use crate::location::{GRANTS, Layout, Ledger};
use crate::probe::{HostProbe, Pressure, Source, Totals, digits, memory_peak_of, unreadable};
use crate::queue::{BYPASS_CAP, Blocked};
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
    pub(crate) fn pauses(self) -> bool {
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
    /// Scopes of those grants ended and removed after the fence.
    pub reclaimed: usize,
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
    deadline_ms: u64,
}

impl Counted {
    /// What the grant counts as: `max(reservation, observed)` per
    /// resource.
    pub(crate) fn memory_bytes(&self) -> u64 {
        self.reserved
            .memory_bytes
            .max(self.observed_memory_bytes.unwrap_or(0))
    }

    pub(crate) fn millicores(&self) -> u64 {
        self.reserved
            .millicores
            .max(self.observed_millicores.unwrap_or(0))
    }

    pub(crate) fn deadline_ms(&self) -> u64 {
        self.deadline_ms
    }
}

/// Everything the decision reads; it reads nothing else.
pub(crate) struct Input<'a> {
    pub(crate) budget: Totals,
    pub(crate) mem_available_bytes: u64,
    pub(crate) mem_full_avg10: Pressure,
    pub(crate) grants: &'a [Counted],
    /// The parent cgroup's smoothed CPU; `None` while warming up.
    pub(crate) parent_millicores: Option<u64>,
    pub(crate) request: Request,
    pub(crate) paused: bool,
    pub(crate) now_ms: u64,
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
    let memory: u128 = i.grants.iter().map(|g| u128::from(g.memory_bytes())).sum();
    let grant_cpu: u128 = i.grants.iter().map(|g| u128::from(g.millicores())).sum();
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

/// What the queue does with a request this round.
pub(crate) enum Choice {
    Grant { bypass: bool },
    Hold { blocked: Blocked, paused: bool },
    Refuse(Refusal),
}

/// The queue's decision for the request at index `at` of the live
/// tickets: the head is granted whenever admission admits it; a later
/// request only by EASY-backfill, and never once the head has been
/// bypassed [`BYPASS_CAP`] times in a row.
pub(crate) fn choose(
    i: &Input<'_>,
    at: usize,
    head: Request,
    head_bypassed: u64,
    max_duration_ms: u64,
) -> Choice {
    let (decision, paused) = decide(i);
    match decision {
        Decision::Refuse(r) => Choice::Refuse(r),
        Decision::Wait(w) => Choice::Hold {
            blocked: Blocked::Admission(w),
            paused,
        },
        Decision::Admit if at == 0 => Choice::Grant { bypass: false },
        Decision::Admit if head_bypassed >= BYPASS_CAP => Choice::Hold {
            blocked: Blocked::BypassCap,
            paused,
        },
        Decision::Admit if backfill_spares_head(i, head, max_duration_ms) => {
            Choice::Grant { bypass: true }
        }
        Decision::Admit => Choice::Hold {
            blocked: Blocked::HeadFirst,
            paused,
        },
    }
}

/// EASY-backfill: the candidate may go first when it ends by the head's
/// shadow time, or when both fit at it. Unattributed parent CPU never
/// ends, so a head that never fits is never bypassed.
fn backfill_spares_head(i: &Input<'_>, head: Request, max_duration_ms: u64) -> bool {
    let b = i.budget;
    let grant_cpu: u128 = i.grants.iter().map(|g| u128::from(g.millicores())).sum();
    let unattributed = u128::from(i.parent_millicores.unwrap_or(0)).saturating_sub(grant_cpu);
    let mut instants: Vec<u64> = i
        .grants
        .iter()
        .map(Counted::deadline_ms)
        .filter(|d| *d > i.now_ms)
        .collect();
    instants.push(i.now_ms);
    instants.sort_unstable();
    instants.dedup();
    let free_at = |t: u64| {
        let (mut mem, mut cpu) = (0u128, unattributed);
        for g in i.grants.iter().filter(|g| g.deadline_ms() > t) {
            mem += u128::from(g.memory_bytes());
            cpu += u128::from(g.millicores());
        }
        (
            u128::from(b.memory_bytes).saturating_sub(mem),
            u128::from(b.millicores).saturating_sub(cpu),
        )
    };
    let fits = |(mem, cpu): (u128, u128), r: Request, extra: Option<Request>| {
        let (em, ec) = extra.map_or((0, 0), |e| (e.memory_bytes(), e.millicores()));
        u128::from(r.memory_bytes()) + u128::from(em) <= mem
            && u128::from(r.millicores()) + u128::from(ec) <= cpu
    };
    // The shadow time: the first of now and the live deadlines at which
    // the grants still running leave room for the head.
    let Some(shadow) = instants.into_iter().find(|t| fits(free_at(*t), head, None)) else {
        return false;
    };
    let ends_by = u128::from(i.now_ms) + u128::from(max_duration_ms) <= u128::from(shadow);
    ends_by || fits(free_at(shadow), head, Some(i.request))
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
        let (round, dead) = self.fence_probed("admit", source, |f, probe| {
            let (counted, reaped) = f.count_live(source)?;
            let (entry, history) = f.cpu_history(cpu_stat, now_ms)?;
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
            let round = Round {
                decision,
                paused,
                reaped: reaped.count,
                reclaimed: 0,
                history,
                probe: probe.clone(),
            };
            Ok((round, reaped.dead))
        })?;
        let reclaimed = reclaim(source, &dead)?;
        Ok(Round { reclaimed, ..round })
    }
}

/// A grant whose holder was proved dead in a round, as its record named
/// it: what the round reclaims once the fence is let go.
#[derive(Clone, Debug)]
pub(crate) struct Dead {
    id: Ulid,
    cgroup_path: Option<String>,
}

/// Ends and removes the scopes of grants reaped in a round. Runs after
/// the fence: a scope that will not empty is never waited on inside it.
/// A failure fails the round by name; nothing is left behind silently.
pub(crate) fn reclaim(source: &Source, dead: &[Dead]) -> Result<usize, Error> {
    let mut reclaimed = 0;
    for grant in dead {
        let Some(rel) = &grant.cgroup_path else {
            continue;
        };
        let dir = cgroup_dir(source, rel)?;
        // A record that names another grant's scope is never followed.
        let own = format!("{}.scope", grant.id);
        if dir.file_name().and_then(|n| n.to_str()) != Some(own.as_str()) {
            return Err(Error::ScopeTeardown {
                path: dir,
                why: format!("the dead grant {} names a scope not its own", grant.id),
            });
        }
        if reclaim_scope(&dir)? {
            reclaimed += 1;
        }
    }
    Ok(reclaimed)
}

/// The most a dead holder's `run.json` may weigh to be amended.
const RUN_RECORD_CAP: u64 = 1 << 20;

/// Best effort, under the fence: adds a `revoked` object to a dead
/// holder's `run.json` in place, keeping every other key. Only a
/// regular file owned by the record's uid is touched; any failure
/// leaves the file as it was found.
fn amend_run(dead: &GrantRecord) -> Option<()> {
    let path = Path::new(&dead.artifact_root).join("run.json");
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != dead.uid || meta.len() > RUN_RECORD_CAP {
        return None;
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    let Value::Object(mut record) = serde_json::from_slice(&bytes).ok()? else {
        return None;
    };
    let mut revoked = serde_json::Map::new();
    revoked.insert("at_ms".to_string(), Value::from(now_ms().ok()));
    revoked.insert("by_pid".to_string(), Value::from(std::process::id()));
    revoked.insert(
        "reason".to_string(),
        Value::from("the holder died holding the grant"),
    );
    record.insert("revoked".to_string(), Value::Object(revoked));
    let mut out = serde_json::to_vec_pretty(&Value::Object(record)).ok()?;
    out.push(b'\n');
    file.set_len(0).ok()?;
    file.seek(SeekFrom::Start(0)).ok()?;
    file.write_all(&out).ok()
}

/// The grants reaped in a round: their locks, held until the fence is
/// let go (the files stay on disk), and what their records named.
pub(crate) struct Reaped {
    pub(crate) count: usize,
    pub(crate) locks: Vec<Held>,
    pub(crate) dead: Vec<Dead>,
}

impl Fence<'_> {
    /// Every live grant as admission counts it, after revoking the
    /// grants whose holders are proved dead.
    pub(crate) fn count_live(&mut self, source: &Source) -> Result<(Vec<Counted>, Reaped), Error> {
        let (live, reaped) = self.live_grants()?;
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
                deadline_ms: g.deadline_ms,
            });
        }
        Ok((counted, reaped))
    }

    /// The CPU sample a round uses: the latest history entry when it is
    /// usable, otherwise a fresh sample of `cpu_stat`, appended.
    pub(crate) fn cpu_history(
        &mut self,
        cpu_stat: &Path,
        now_ms: u64,
    ) -> Result<(UsageEntry, History), Error> {
        Ok(match self.usage_latest()? {
            Some(entry) if entry.usable(now_ms) => (entry, History::Fresh(entry)),
            previous => {
                let entry = self.sample_usage(previous, cpu_stat, now_ms)?;
                (entry, History::Appended(entry))
            }
        })
    }

    /// Samples `cpu_stat`, folds it into `previous` and appends it.
    pub(crate) fn sample_usage(
        &mut self,
        previous: Option<UsageEntry>,
        cpu_stat: &Path,
        now_ms: u64,
    ) -> Result<UsageEntry, Error> {
        let usage = cpu_usage_usec(cpu_stat)?;
        let entry = match previous {
            Some(prev) => prev.next(now_ms, usage),
            None => UsageEntry::first(now_ms, usage),
        };
        self.append_usage(&entry)?;
        Ok(entry)
    }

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
            dead: Vec::new(),
        };
        for stem in names {
            let record = dir.join(format!("{stem}.json"));
            let (uid, id) = grant_name(&record, &stem, prefix)?;
            let lock = dir.join(format!("{stem}.lock"));
            let marker = dir.join(format!("{stem}.revoked"));
            // Read before the reap: a dead holder's record names the
            // scope to reclaim and the run to tell.
            let bytes = match fs::read(&record) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(why) => {
                    return Err(Error::Io {
                        path: record.clone(),
                        why,
                    });
                }
            };
            match self.reap_at(&record, lock, Some(&marker))? {
                Reap::Live => {}
                Reap::Absent => continue,
                Reap::Reaped { lock, .. } => {
                    reaped.count += 1;
                    reaped.locks.push(lock);
                    // An unreadable record is still reaped; its scope is
                    // then reported by no one rather than guessed.
                    if let Ok(dead) = GrantRecord::parse(&record, &bytes)
                        && dead.id == id
                    {
                        let _ = amend_run(&dead);
                        reaped.dead.push(Dead {
                            id,
                            cgroup_path: dead.cgroup_path,
                        });
                    }
                    continue;
                }
            }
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
    memory_peak_of(&cgroup_dir(source, rel)?)
}

/// A grant scope's directory from its cgroup-v2 path below the
/// hierarchy root; every component must be plain.
fn cgroup_dir(source: &Source, rel: &str) -> Result<PathBuf, Error> {
    let root: PathBuf = match source {
        Source::Proc(roots) => roots.cgroup.clone(),
        #[cfg(target_os = "macos")]
        Source::Darwin => {
            return Err(unreadable(
                Path::new(rel),
                "no darwin source for a grant's cgroup",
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
    Ok(dir)
}
