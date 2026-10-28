//! The queue: FIFO tickets, dead waiters reclaimed through their locks,
//! and EASY-backfill capped at [`BYPASS_CAP`] bypasses per head. A
//! request ends in one of four outcomes; only a grant proceeds.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::Error;
use crate::admit::{
    BudgetLine, Cause, Choice, Dead, Input, Refusal, Request, Wait, choose, reclaim,
};
use crate::fence::Fence;
use crate::grant::Grant;
use crate::id::{Ulid, now_ms};
use crate::liveness::{Held, Reap, RecordKind};
use crate::location::{Layout, Ledger, NEXT_TICKET, TICKETS};
use crate::probe::{HostProbe, Source};
use crate::progress::{Cadence, LeaseEvent, Progress, QueueEvent, Waiter};
use crate::record::{self, Class, Fields, GrantRecord, TicketRecord};

/// Consecutive bypasses one head allows; at the next opportunity only
/// the head may be granted (decision 14).
pub const BYPASS_CAP: u64 = 3;
/// How long a request waits in the queue unless told otherwise.
pub const DEFAULT_WAIT_TIMEOUT_MS: u64 = 600_000;
/// A grant's expected duration when the document bounds none.
pub const DEFAULT_MAX_DURATION_MS: u64 = 600_000;

/// What one lease request asks for.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct LeaseRequest {
    /// The pre-minted run id the grant takes.
    pub id: Ulid,
    pub class: Class,
    pub request: Request,
    pub label: String,
    pub purpose: String,
    pub max_duration_ms: u64,
    pub wait_timeout_ms: u64,
    /// The run directory, absolute.
    pub artifact_root: String,
    pub session: bool,
}

impl LeaseRequest {
    /// A request with an empty purpose, the default duration and wait
    /// timeout, and no session.
    pub fn new(
        id: Ulid,
        class: Class,
        request: Request,
        label: impl Into<String>,
        artifact_root: impl Into<String>,
    ) -> Self {
        Self {
            id,
            class,
            request,
            label: label.into(),
            purpose: String::new(),
            max_duration_ms: DEFAULT_MAX_DURATION_MS,
            wait_timeout_ms: DEFAULT_WAIT_TIMEOUT_MS,
            artifact_root: artifact_root.into(),
            session: false,
        }
    }

    pub fn with_purpose(mut self, purpose: impl Into<String>) -> Self {
        self.purpose = purpose.into();
        self
    }

    pub fn with_max_duration_ms(mut self, ms: u64) -> Self {
        self.max_duration_ms = ms;
        self
    }

    pub fn with_wait_timeout_ms(mut self, ms: u64) -> Self {
        self.wait_timeout_ms = ms;
        self
    }

    pub fn with_session(mut self, session: bool) -> Self {
        self.session = session;
        self
    }

    /// Refuses what peers could not parse back, before anything is
    /// written.
    fn validate(&self) -> Result<(), Error> {
        let bad = |why: String| Err(Error::RequestInvalid { why });
        if self.label.is_empty() || self.label.chars().any(char::is_control) {
            return bad("the label must be non-empty text without control characters".into());
        }
        if self.purpose.chars().any(char::is_control) {
            return bad("the purpose holds a control character".into());
        }
        if !self.artifact_root.starts_with('/') || self.artifact_root.chars().any(char::is_control)
        {
            return bad(format!(
                "the artifact root {:?} is not an absolute path",
                self.artifact_root
            ));
        }
        if self.max_duration_ms == 0 {
            return bad("the maximum duration is zero".into());
        }
        Ok(())
    }
}

/// Where a round reads the host and the parent cgroup's CPU counter.
#[derive(Clone, Debug)]
pub struct Probes {
    source: Source,
    cpu_stat: PathBuf,
}

impl Probes {
    pub fn new(source: Source, cpu_stat: impl Into<PathBuf>) -> Self {
        Self {
            source,
            cpu_stat: cpu_stat.into(),
        }
    }

    /// The parent cgroup's `cpu.stat`.
    pub fn cpu_stat(&self) -> &Path {
        &self.cpu_stat
    }
}

/// The answer to a lease request. The set is closed on purpose: a
/// caller that matches it cannot grow a fifth outcome, and only
/// [`Outcome::Granted`] carries a grant.
#[derive(Debug)]
pub enum Outcome<'l> {
    Granted(Grant<'l>),
    /// Still waiting; the ticket continues with [`Ticket::round`] or
    /// [`Ticket::wait`].
    Queued(Ticket<'l>),
    Refused(Refused),
    Timeout(TimedOut),
}

/// Outcomes that let a caller proceed without a grant: none, and the
/// outcome-space fixture holds this list to empty.
pub const SILENT_PROCEED: &[&str] = &[];

impl Outcome<'_> {
    /// Whether the caller may start a browser: only with a grant.
    pub fn proceeds(&self) -> bool {
        matches!(self, Outcome::Granted(_))
    }

    /// The outcome's name.
    pub fn kind(&self) -> &'static str {
        match self {
            Outcome::Granted(_) => "granted",
            Outcome::Queued(_) => "queued",
            Outcome::Refused(_) => "refused",
            Outcome::Timeout(_) => "timeout",
        }
    }
}

/// A named refusal: no grant was or will be made for this request.
#[derive(Debug)]
pub enum Refused {
    /// `request-will-not-fit`: waiting can never help.
    WillNotFit(Refusal),
    /// The ledger, the probe or the request itself failed by name.
    Ledger(Error),
}

impl Refused {
    /// The stable refusal spelling.
    pub fn code(&self) -> &'static str {
        match self {
            Refused::WillNotFit(r) => r.code(),
            Refused::Ledger(e) => e.code(),
        }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::WillNotFit(r) => write!(
                f,
                "{}: {} MiB and {} millicores exceed the budget of {} MiB and {} millicores",
                r.code(),
                r.request.memory_bytes() >> 20,
                r.request.millicores(),
                r.budget.memory_bytes >> 20,
                r.budget.millicores
            ),
            Refused::Ledger(e) => e.fmt(f),
        }
    }
}

/// `lease-timeout`: the request waited its whole timeout ungranted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TimedOut {
    pub waited_ms: u64,
    pub wait_timeout_ms: u64,
}

impl TimedOut {
    pub fn code(&self) -> &'static str {
        "lease-timeout"
    }
}

/// Why a queued request was not granted this round.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Blocked {
    /// The admission gate is shut for this request itself.
    Admission(Wait),
    /// The request fits, but the head has already been bypassed
    /// [`BYPASS_CAP`] times in a row.
    BypassCap,
    /// The request fits, but granting it could delay the head.
    HeadFirst,
}

impl Blocked {
    /// The stable spellings of the causes.
    pub fn codes(&self) -> Vec<&'static str> {
        match self {
            Blocked::Admission(w) => w.causes.iter().map(|c| c.code()).collect(),
            Blocked::BypassCap => vec!["bypass-cap"],
            Blocked::HeadFirst => vec!["head-first"],
        }
    }

    /// The budget line when the budget is a blocking cause.
    pub fn budget(&self) -> Option<BudgetLine> {
        match self {
            Blocked::Admission(w)
                if w.causes.iter().any(|c| {
                    matches!(
                        c,
                        Cause::BudgetMemory | Cause::BudgetCpu | Cause::Hysteresis
                    )
                }) =>
            {
                Some(w.line)
            }
            _ => None,
        }
    }
}

/// A queued request's place after its latest round.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Status {
    /// 1-based.
    pub position: u64,
    pub ahead_of: Vec<Waiter>,
    pub blocked: Blocked,
    /// Consecutive bypasses of this request while it is the head.
    pub bypassed: u64,
    pub bypassed_by: Option<String>,
}

/// A waiting request. Its liveness lock is held for as long as the
/// handle lives; a peer that finds the lock free reclaims the ticket.
#[derive(Debug)]
pub struct Ticket<'l> {
    ledger: &'l Ledger,
    probes: Probes,
    request: LeaseRequest,
    record: TicketRecord,
    _lock: Held,
    paused: bool,
    status: Option<Status>,
    changed: bool,
    cadence: Cadence,
    /// The record was already removed by [`Ticket::withdraw`].
    left: bool,
}

/// The queue state kept in the ticket counter file: the next ticket
/// number and the current head's consecutive bypasses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct QueueState {
    next: u64,
    head: Option<u64>,
    bypassed: u64,
    bypassed_by: Option<String>,
}

impl Ledger {
    /// The one lease-request entry point. The ticket and its lock are
    /// created in one fence hold; a first admission round follows at
    /// `now_ms`. Every failure is a named [`Refused`], never a proceed.
    pub fn request<'l>(
        &'l self,
        request: LeaseRequest,
        probes: Probes,
        now_ms: u64,
        progress: &mut dyn FnMut(&Progress),
    ) -> Outcome<'l> {
        if let Err(e) = request.validate() {
            return refuse(Refused::Ledger(e), progress);
        }
        let minted = self.fence("ticket", |f| {
            let mut state = f.queue_state()?;
            let id = state.next;
            state.next = id.checked_add(1).ok_or_else(|| Error::RecordInvalid {
                path: f.ledger.root().join(NEXT_TICKET),
                why: "the ticket counter is exhausted".to_string(),
            })?;
            // The counter moves first so a number is never handed out
            // twice, even if a later write fails.
            f.store_queue_state(&state)?;
            let record = TicketRecord {
                id,
                label: request.label.clone(),
                purpose: request.purpose.clone(),
                class: request.class,
                reservation_mem_mib: request.request.memory_bytes() >> 20,
                reservation_millicores: request.request.millicores(),
                max_duration_ms: request.max_duration_ms,
                wait_timeout_ms: request.wait_timeout_ms,
                created_at_ms: now_ms,
            };
            let lock = f.hold(RecordKind::Ticket, &id.to_string())?;
            f.store_ticket(&record)?;
            Ok((record, lock))
        });
        let (record, lock) = match minted {
            Ok(minted) => minted,
            Err(e) => return refuse(Refused::Ledger(e), progress),
        };
        let ticket = Ticket {
            ledger: self,
            probes,
            request,
            record,
            _lock: lock,
            paused: false,
            status: None,
            changed: true,
            cadence: Cadence::new(),
            left: false,
        };
        ticket.round(now_ms, progress)
    }
}

/// What one fenced round decided.
enum Step {
    Granted(GrantRecord, Held),
    Queued(Status, bool),
    Refused(Refusal),
    Timeout(u64),
}

impl<'l> Ticket<'l> {
    /// The ticket number.
    pub fn number(&self) -> u64 {
        self.record.id
    }

    /// When the request entered the queue.
    pub fn requested_at_ms(&self) -> u64 {
        self.record.created_at_ms
    }

    /// The place found by the latest round.
    pub fn status(&self) -> Option<&Status> {
        self.status.as_ref()
    }

    /// One fenced round at `now_ms`: reclaim dead waiters and grants,
    /// probe once, decide, and emit whatever changed.
    pub fn round(mut self, now_ms: u64, progress: &mut dyn FnMut(&Progress)) -> Outcome<'l> {
        let ledger = self.ledger;
        let fenced = ledger.fence_probed("queue", &self.probes.source, |f, probe| {
            queue_round(
                f,
                probe,
                &self.probes,
                &self.request,
                &self.record,
                self.paused,
                now_ms,
            )
        });
        // Dead holders' scopes are ended after the fence. A round that
        // cannot end them fails by name, and a grant it made is let go.
        let (step, unreclaimed) = match fenced {
            Ok((step, dead)) => match (step, reclaim(&self.probes.source, &dead)) {
                (step @ Step::Granted(..), reclaimed) => (Ok(step), reclaimed.err()),
                (_, Err(e)) => (Err(e), None),
                (step, Ok(_)) => (Ok(step), None),
            },
            Err(e) => (Err(e), None),
        };
        match step {
            Ok(Step::Granted(record, lock)) => {
                let queued_ms = now_ms.saturating_sub(self.record.created_at_ms);
                let id = record.id;
                let grant = Grant::new(ledger, record, lock, queued_ms, self.probes.clone());
                if let Some(e) = unreclaimed {
                    drop(grant);
                    return refuse(Refused::Ledger(e), progress);
                }
                progress(&Progress::Queue(QueueEvent::Granted { id, queued_ms }));
                progress(&Progress::Lease(LeaseEvent::Granted { id }));
                Outcome::Granted(grant)
            }
            Ok(Step::Queued(status, paused)) => {
                self.paused = paused;
                self.changed = self.observe(status, progress);
                Outcome::Queued(self)
            }
            Ok(Step::Refused(r)) => refuse(Refused::WillNotFit(r), progress),
            Ok(Step::Timeout(waited_ms)) => {
                progress(&Progress::Queue(QueueEvent::Timeout { waited_ms }));
                Outcome::Timeout(TimedOut {
                    waited_ms,
                    wait_timeout_ms: self.record.wait_timeout_ms,
                })
            }
            Err(e) => self.abandon(e, progress),
        }
    }

    /// The delay before the next round at `now_ms`: the queue cadence,
    /// cut short at the wait timeout. A caller that must not sleep
    /// inside the lease uses this with [`Ticket::round`].
    pub fn next_delay_ms(&mut self, now_ms: u64) -> u64 {
        let delay = self.cadence.delay_after(self.changed);
        let deadline = self
            .record
            .created_at_ms
            .saturating_add(self.record.wait_timeout_ms);
        delay.min(deadline.saturating_sub(now_ms))
    }

    /// Rounds at the queue cadence until the request is granted,
    /// refused or times out; never returns [`Outcome::Queued`].
    pub fn wait(self, progress: &mut dyn FnMut(&Progress)) -> Outcome<'l> {
        let mut ticket = self;
        loop {
            let now = match now_ms() {
                Ok(now) => now,
                Err(e) => return ticket.abandon(e, progress),
            };
            let sleep_ms = ticket.next_delay_ms(now);
            std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
            let now = match now_ms() {
                Ok(now) => now,
                Err(e) => return ticket.abandon(e, progress),
            };
            match ticket.round(now, progress) {
                Outcome::Queued(next) => ticket = next,
                done => return done,
            }
        }
    }

    /// Leaves the queue and reports whether the record went. On an
    /// error the lock is still let go, so the next peer's round
    /// reclaims the record; the lock file stays either way.
    pub fn withdraw(mut self) -> Result<(), Error> {
        let id = self.record.id.to_string();
        self.left = true;
        self.ledger
            .fence("leave", |f| f.delete_record(RecordKind::Ticket, &id))
            .map(|_| ())
    }

    /// Emits the events a new status implies and reports whether any
    /// changed.
    fn observe(&mut self, status: Status, progress: &mut dyn FnMut(&Progress)) -> bool {
        let mut changed = false;
        let moved = match &self.status {
            None => true,
            Some(old) => {
                old.position != status.position
                    || old.ahead_of != status.ahead_of
                    || old.blocked.budget().is_some() != status.blocked.budget().is_some()
            }
        };
        if moved {
            changed = true;
            progress(&Progress::Queue(QueueEvent::Position {
                position: status.position,
                ahead_of: status.ahead_of.clone(),
                budget: status.blocked.budget(),
            }));
        }
        let before = self.status.as_ref().map_or(0, |s| s.bypassed);
        if status.bypassed > before {
            changed = true;
            progress(&Progress::Queue(QueueEvent::Backfilled {
                by: status.bypassed_by.clone().unwrap_or_default(),
                count: status.bypassed,
            }));
        }
        self.status = Some(status);
        changed
    }

    /// Refuses after a failed round. The ticket record is removed when
    /// the fence allows; otherwise dropping the lock lets the next
    /// peer's round reclaim it, so the refusal stands either way.
    fn abandon(self, e: Error, progress: &mut dyn FnMut(&Progress)) -> Outcome<'l> {
        drop(self);
        refuse(Refused::Ledger(e), progress)
    }
}

impl Drop for Ticket<'_> {
    /// Leaves the queue: the record goes first, then the lock. When the
    /// fence cannot be had, the freed lock lets the next peer's round
    /// reclaim the record instead.
    fn drop(&mut self) {
        if self.left {
            return;
        }
        let id = self.record.id.to_string();
        let _ = self
            .ledger
            .fence("leave", |f| f.delete_record(RecordKind::Ticket, &id));
    }
}

fn refuse<'l>(refused: Refused, progress: &mut dyn FnMut(&Progress)) -> Outcome<'l> {
    progress(&Progress::Queue(QueueEvent::Refused {
        code: refused.code(),
        message: refused.to_string(),
    }));
    Outcome::Refused(refused)
}

/// The body of one round, under the fence with one host probe.
fn queue_round(
    f: &mut Fence<'_>,
    probe: &HostProbe,
    probes: &Probes,
    request: &LeaseRequest,
    ticket: &TicketRecord,
    paused: bool,
    now_ms: u64,
) -> Result<(Step, Vec<Dead>), Error> {
    // Reclaimed and reaped locks are let go as the body returns, still
    // inside the fence.
    let (tickets, _reclaimed) = f.live_tickets()?;
    let mut state = f.queue_state()?;
    if let Some(t) = tickets.iter().find(|t| t.id >= state.next) {
        return Err(Error::RecordInvalid {
            path: f.ledger.root().join(NEXT_TICKET),
            why: format!("ticket {} is at or above the counter {}", t.id, state.next),
        });
    }
    let mine = ticket.id;
    let Some(at) = tickets.iter().position(|t| t.id == mine) else {
        return Err(Error::TicketLost { id: mine });
    };
    let head = &tickets[0];
    let head_bypassed = if state.head == Some(head.id) {
        state.bypassed
    } else {
        0
    };
    let head_request = Request::new(head.reservation_mem_mib, head.reservation_millicores)
        .ok_or_else(|| Error::RecordInvalid {
            path: f.ledger.root().join(TICKETS),
            why: format!("ticket {} reserves an unrepresentable amount", head.id),
        })?;
    let (counted, reaped) = f.count_live(&probes.source)?;
    let (entry, _) = f.cpu_history(&probes.cpu_stat, now_ms)?;
    let a = &probe.admission;
    let input = Input {
        budget: a.budget,
        mem_available_bytes: a.mem_available_bytes,
        mem_full_avg10: a.mem_full_avg10,
        grants: &counted,
        parent_millicores: entry.ewma_millicores,
        request: request.request,
        paused,
        now_ms,
    };
    let choice = choose(
        &input,
        at,
        head_request,
        head_bypassed,
        request.max_duration_ms,
    );
    let mine_text = mine.to_string();
    let waited = now_ms.saturating_sub(ticket.created_at_ms);
    // A round that runs after the wait timeout never grants: the
    // caller's bound holds even when the round itself ran late.
    let choice = match choice {
        Choice::Grant { .. } if waited > ticket.wait_timeout_ms => Choice::Hold {
            blocked: Blocked::HeadFirst,
            paused,
        },
        other => other,
    };
    let step = match choice {
        Choice::Refuse(r) => {
            f.delete_record(RecordKind::Ticket, &mine_text)?;
            Step::Refused(r)
        }
        Choice::Grant { bypass } => {
            let deadline_ms = now_ms.checked_add(request.max_duration_ms).ok_or_else(|| {
                Error::RequestInvalid {
                    why: "the grant deadline overflows the clock".to_string(),
                }
            })?;
            let record = GrantRecord {
                id: request.id,
                class: request.class,
                reservation_mem_mib: request.request.memory_bytes() >> 20,
                reservation_millicores: request.request.millicores(),
                observed_mem_peak_mib: None,
                observed_cpu_millicores_smoothed: None,
                observed_source: None,
                pid: std::process::id(),
                uid: f.ledger.uid(),
                label: request.label.clone(),
                purpose: request.purpose.clone(),
                max_duration_ms: request.max_duration_ms,
                deadline_ms,
                extended: false,
                session: request.session,
                cgroup_path: None,
                artifact_root: request.artifact_root.clone(),
                created_at_ms: now_ms,
            };
            f.claim_at(request.id, now_ms)?;
            let lock = f.hold(RecordKind::Grant, &request.id.to_string())?;
            f.store_grant(&record)?;
            f.delete_record(RecordKind::Ticket, &mine_text)?;
            // Counted only once the grant stands.
            if bypass {
                state.head = Some(head.id);
                state.bypassed = head_bypassed + 1;
                state.bypassed_by = Some(request.label.clone());
                f.store_queue_state(&state)?;
            }
            Step::Granted(record, lock)
        }
        Choice::Hold { blocked, paused } => {
            if waited >= ticket.wait_timeout_ms {
                f.delete_record(RecordKind::Ticket, &mine_text)?;
                Step::Timeout(waited)
            } else {
                let (bypassed, bypassed_by) = if at == 0 && state.head == Some(mine) {
                    (state.bypassed, state.bypassed_by.clone())
                } else {
                    (0, None)
                };
                let status = Status {
                    position: at as u64 + 1,
                    ahead_of: tickets[..at]
                        .iter()
                        .map(|t| Waiter {
                            label: t.label.clone(),
                            purpose: t.purpose.clone(),
                            class: t.class,
                        })
                        .collect(),
                    blocked,
                    bypassed,
                    bypassed_by,
                };
                Step::Queued(status, paused)
            }
        }
    };
    Ok((step, reaped.dead))
}

impl Fence<'_> {
    /// Every live ticket, of every user, in ticket order. A ticket
    /// whose waiter is proved dead is reclaimed and left out; any entry
    /// that is not a ticket record or lock is refused.
    pub(crate) fn live_tickets(&mut self) -> Result<(Vec<TicketRecord>, Vec<Held>), Error> {
        let root = self.ledger.root().to_path_buf();
        let (dir, prefix) = match self.ledger.layout() {
            Layout::Nested => (root.join(TICKETS), ""),
            Layout::Flat => (root.clone(), "ticket-"),
        };
        let mut found: Vec<(u64, String)> = Vec::new();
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
                let number = ticket_number(&entry.path(), &stem[prefix.len()..], prefix)?;
                found.push((number, stem.to_string()));
            } else if !name.ends_with(".lock") {
                return Err(stray(&entry.path(), "not a ticket record or lock"));
            }
        }
        found.sort();
        if let Some(w) = found.windows(2).find(|w| w[0].0 == w[1].0) {
            return Err(stray(
                &dir.join(format!("{}.json", w[1].1)),
                "two records share a ticket number",
            ));
        }
        let mut live = Vec::new();
        let mut reclaimed = Vec::new();
        for (number, stem) in found {
            let record = dir.join(format!("{stem}.json"));
            let lock = dir.join(format!("{stem}.lock"));
            match self.reap_at(&record, lock, None)? {
                Reap::Live => {}
                Reap::Absent => continue,
                Reap::Reaped { lock, .. } => {
                    reclaimed.push(lock);
                    continue;
                }
            }
            let bytes = fs::read(&record).map_err(|why| Error::Io {
                path: record.clone(),
                why,
            })?;
            let ticket = TicketRecord::parse(&record, &bytes)?;
            if ticket.id != number {
                return Err(Error::RecordInvalid {
                    path: record,
                    why: format!("the record names ticket {}", ticket.id),
                });
            }
            live.push(ticket);
        }
        Ok((live, reclaimed))
    }

    /// The ticket counter and the head's bypass count. An empty file is
    /// a fresh queue; anything that does not validate is refused.
    fn queue_state(&self) -> Result<QueueState, Error> {
        let path = self.ledger.root().join(NEXT_TICKET);
        let bytes = fs::read(&path).map_err(|why| Error::Io {
            path: path.clone(),
            why,
        })?;
        if bytes.is_empty() {
            return Ok(QueueState {
                next: 1,
                ..QueueState::default()
            });
        }
        let Some(body) = bytes.strip_suffix(b"\n") else {
            return Err(Error::RecordTruncated { path });
        };
        let mut f = Fields::new(&path, record::object(&path, body)?);
        let state = QueueState {
            next: f.positive("next")?,
            head: f.opt_uint("head")?,
            bypassed: f.uint("bypassed")?,
            bypassed_by: f.opt_text("bypassed_by")?,
        };
        f.done()?;
        let consistent = match state.head {
            None => state.bypassed == 0 && state.bypassed_by.is_none(),
            Some(head) => {
                head > 0
                    && head < state.next
                    && state.bypassed <= BYPASS_CAP
                    && (state.bypassed > 0) == state.bypassed_by.is_some()
            }
        };
        if !consistent {
            return Err(Error::RecordInvalid {
                path,
                why: "the head and its bypass count disagree".to_string(),
            });
        }
        Ok(state)
    }

    fn store_queue_state(&mut self, state: &QueueState) -> Result<(), Error> {
        let path = self.ledger.root().join(NEXT_TICKET);
        let line = record::render(&[
            ("next", Value::from(state.next)),
            ("head", Value::from(state.head)),
            ("bypassed", Value::from(state.bypassed)),
            ("bypassed_by", Value::from(state.bypassed_by.clone())),
        ]);
        self.write_record_at(&path, line.as_bytes())
    }
}

fn stray(path: &Path, why: &str) -> Error {
    Error::RecordInvalid {
        path: path.to_path_buf(),
        why: format!("unexpected entry among tickets: {why}"),
    }
}

/// The ticket number a record file name carries; a flat name also
/// carries the owner's uid, which only has to be well formed.
fn ticket_number(path: &Path, rest: &str, prefix: &str) -> Result<u64, Error> {
    let number = if prefix.is_empty() {
        rest
    } else {
        let (uid, number) = rest
            .split_once('-')
            .ok_or_else(|| stray(path, "no uid in a flat ticket name"))?;
        decimal(uid)
            .and_then(|u| u32::try_from(u).ok())
            .ok_or_else(|| stray(path, "a malformed uid"))?;
        number
    };
    decimal(number)
        .filter(|n| *n > 0)
        .ok_or_else(|| stray(path, "the name is not a ticket number"))
}

/// A canonical decimal: digits only, no sign, no leading zero.
fn decimal(word: &str) -> Option<u64> {
    let canonical = !word.is_empty()
        && word.bytes().all(|b| b.is_ascii_digit())
        && (word == "0" || !word.starts_with('0'));
    if canonical { word.parse().ok() } else { None }
}
