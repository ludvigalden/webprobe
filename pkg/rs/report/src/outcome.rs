//! The outcome model: step outcomes and run-level conditions in, one
//! verdict out.

use std::fmt;

use crate::code::Code;
use crate::consistency;
use crate::exit::{Exit, PRECEDENCE};
use crate::record::{Cell, Detail, Elision, Limitation, NotRunCause};

/// A step's outcome, from a closed set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Status {
    /// A check held, or an action, read or capture completed.
    Ok,
    /// A check was evaluated and is false, or a loop assertion exhausted.
    Fail,
    /// A declared-tolerated miss: an absorbed optional miss or a fired
    /// warn guard.
    Warn,
    /// The step could not be performed or evaluated.
    Error,
    /// The step was present but not reached.
    NotRun,
}

impl Status {
    /// Every status, in declaration order.
    pub const ALL: [Status; 5] = [
        Status::Ok,
        Status::Fail,
        Status::Warn,
        Status::Error,
        Status::NotRun,
    ];

    /// The status as printed. FAIL is upper case so it stands out among
    /// passing lines.
    pub fn spelling(self) -> &'static str {
        ["ok", "FAIL", "warn", "error", "not-run"][self as usize]
    }

    /// Whether a check with this status judged something.
    fn evaluated(self) -> bool {
        matches!(self, Status::Ok | Status::Fail | Status::Warn)
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.spelling())
    }
}

/// The kind of truth judgement a step makes. Steps that are not checks
/// (actions, reads, captures, waits, prints, screenshots) carry none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Check {
    Expect,
    /// One `is` row of an `expect-fields`; each row is its own check.
    ExpectFieldsRow,
    ExpectFocused,
    ExpectOrdered,
    ExpectSameSet,
    /// A `repeat … until`: ok when the condition held. An exhausted
    /// loop is the step's own error (`bound-exhausted`), so FAIL never
    /// arises from exhaustion.
    RepeatUntil,
    /// An `each … overflow=fail` overflow.
    EachOverflow,
    /// A `guard … =fail` tripwire.
    FailGuard,
}

impl Check {
    /// Tripwires prove nothing while silent: a page without scripts has
    /// no console errors. They count only once they fire.
    fn counts_only_when_failed(self) -> bool {
        matches!(self, Check::EachOverflow | Check::FailGuard)
    }

    fn executed(self, status: Status) -> bool {
        if self.counts_only_when_failed() {
            status == Status::Fail
        } else {
            status.evaluated()
        }
    }
}

/// One step's record: its outcome, what it declared, and the
/// presentation fields. Only the status, check kind and code feed the
/// verdict.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Step {
    status: Status,
    check: Option<Check>,
    code: Option<Code>,
    /// The step's cause-level answer to "may a re-run differ", over the
    /// code's flag.
    retry: Option<bool>,
    elisions: Vec<Elision>,
    not_run: Option<NotRunCause>,
    cell: Option<usize>,
    seq: u64,
    detail: Detail,
    /// Set by the caller for reporting steps the record alone cannot
    /// name: prints and artifact-free reads.
    reported: bool,
}

impl Step {
    pub fn new(status: Status, check: Option<Check>) -> Self {
        Self {
            status,
            check,
            code: None,
            retry: None,
            elisions: Vec::new(),
            not_run: None,
            cell: None,
            seq: 0,
            detail: Detail::default(),
            reported: false,
        }
    }

    /// Mark the step as a reporting step: it prints at the `steps`
    /// level even when nothing about it failed and it carries no
    /// check, capture, elision or artifact.
    #[must_use]
    pub fn reporting(mut self) -> Self {
        self.reported = true;
        self
    }

    /// Whether the step's record prints at the `steps` level: checks,
    /// captures, prints, screenshots, warns, elided actions, and
    /// anything that failed.
    pub fn is_reporting(&self) -> bool {
        self.reported
            || matches!(self.status, Status::Fail | Status::Warn | Status::Error)
            || self.check.is_some()
            || self.detail.capture.is_some()
            || !self.elisions.is_empty()
            || !self.detail.artifacts.is_empty()
    }

    /// The named code explaining a FAIL, warn or error.
    #[must_use]
    pub fn with_code(mut self, code: Code) -> Self {
        self.code = Some(code);
        self
    }

    /// What this step's own cause says about a re-run, over its code's
    /// flag.
    #[must_use]
    pub fn with_retryable(mut self, retry: bool) -> Self {
        self.retry = Some(retry);
        self
    }

    /// Declare an elision on this step's record.
    #[must_use]
    pub fn with_elision(mut self, elision: Elision) -> Self {
        self.elisions.push(elision);
        self
    }

    /// Why a not-run step was not reached.
    #[must_use]
    pub fn with_not_run_cause(mut self, cause: NotRunCause) -> Self {
        self.not_run = Some(cause);
        self
    }

    /// Place the step in the run's cell at this index.
    #[must_use]
    pub fn in_cell(mut self, cell: usize) -> Self {
        self.cell = Some(cell);
        self
    }

    #[must_use]
    pub fn with_detail(mut self, detail: Detail) -> Self {
        self.detail = detail;
        self
    }

    /// How long the step took; a run records it for every step.
    #[must_use]
    pub fn with_duration(mut self, duration_ms: u64) -> Self {
        self.detail.duration_ms = Some(duration_ms);
        self
    }

    pub fn elisions(&self) -> &[Elision] {
        &self.elisions
    }

    pub fn not_run_cause(&self) -> Option<NotRunCause> {
        self.not_run
    }

    pub fn cell(&self) -> Option<usize> {
        self.cell
    }

    /// The step's event number within the run, assigned when pushed.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn detail(&self) -> &Detail {
        &self.detail
    }

    /// The presentation fields, mutably, for the redaction funnel.
    pub(crate) fn detail_mut(&mut self) -> &mut Detail {
        &mut self.detail
    }

    /// Name the session command `id` before the step's path, as the wire
    /// spells it.
    pub fn of_command(&mut self, id: &str) {
        self.detail.path = format!("cmd:{id}/{}", self.detail.path);
    }

    /// Withhold the capture file `rel`: its artifact leaves the record
    /// and the capture is marked, so the manifest nulls `rel`, `sha256`
    /// and `inline`. Returns whether this step held it.
    pub fn withhold(&mut self, rel: &str) -> bool {
        let before = self.detail.artifacts.len();
        self.detail.artifacts.retain(|artifact| {
            !(artifact.kind == crate::record::ArtifactKind::Capture && artifact.rel == rel)
        });
        let held = self.detail.artifacts.len() != before;
        if held {
            // The preview is the file's own first bytes: it goes with it.
            self.detail.observed = None;
            self.detail.observed_truncated = false;
            if let Some(capture) = &mut self.detail.capture {
                capture.withheld = true;
                capture.inline = None;
            }
        }
        held
    }

    /// The declared elisions, mutably, for the redaction funnel.
    pub(crate) fn elisions_mut(&mut self) -> &mut [Elision] {
        &mut self.elisions
    }

    /// An `ok` check or capture that took zero milliseconds: evidence
    /// that it may not have looked at anything. A flag, never a code.
    pub fn suspect_zero_duration(&self) -> bool {
        self.status == Status::Ok
            && (self.check.is_some() || self.detail.capture.is_some())
            && self.detail.duration_ms == Some(0)
    }

    pub fn status(&self) -> Status {
        self.status
    }

    /// What the encodings show of `observed`: a check's operand, or the
    /// words of a page a guard tells, cut to
    /// its head, everything else as it is.
    pub(crate) fn observed_shown(&self) -> Option<std::borrow::Cow<'_, str>> {
        let observed = self.detail.observed.as_deref()?;
        Some(match self.check.filter(|_| self.status != Status::Error) {
            Some(Check::Expect)
                if self
                    .detail
                    .expected
                    .as_ref()
                    .is_some_and(|expected| expected.op == "ends-with") =>
            {
                crate::record::operand_tail(observed)
            }
            Some(
                Check::Expect
                | Check::ExpectFieldsRow
                | Check::ExpectOrdered
                | Check::ExpectSameSet
                | Check::FailGuard,
            ) => crate::record::operand_head(observed),
            _ => observed.into(),
        })
    }

    pub fn check(&self) -> Option<Check> {
        self.check
    }

    pub fn code(&self) -> Option<Code> {
        self.code
    }

    /// Whether this step is a check that reached evaluation.
    pub fn executed_check(&self) -> bool {
        self.check.is_some_and(|check| check.executed(self.status))
    }
}

/// A run-level condition, raised independently of any step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Condition {
    /// The command line was malformed.
    Usage,
    /// The document was refused before any lease.
    Refused,
    /// A named infrastructure failure.
    Infra(Code),
    /// A signal arrived; the code is [`Code::Sigint`] or
    /// [`Code::Sigterm`].
    Interrupted(Code),
}

impl Condition {
    /// The condition's cause, or `None` when its code belongs to another
    /// exit class: an infra condition must carry an infra code and an
    /// interrupt a signal code, or the verdict would misreport the run.
    fn cause(self) -> Option<Cause> {
        match self {
            Condition::Usage => Some(Cause::Usage),
            Condition::Refused => Some(Cause::Refused),
            Condition::Infra(code) => (code.class() == Exit::Infra).then_some(Cause::Infra(code)),
            Condition::Interrupted(code) => matches!(code.class(), Exit::Sigint | Exit::Sigterm)
                .then_some(Cause::Interrupted(code)),
        }
    }
}

/// Why a run raised an exit class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cause {
    Usage,
    Refused,
    Interrupted(Code),
    Infra(Code),
    /// The first errored step, by its 1-based event number.
    Error {
        step: usize,
        code: Option<Code>,
        /// What the step's own cause says about a re-run, over the
        /// code's flag: `navigation-failed` is retryable for a transport
        /// failure and not for a refusing HTTP status.
        retry: Option<bool>,
    },
    /// The first failed step, by its 1-based event number.
    Fail {
        step: usize,
        code: Option<Code>,
    },
    /// The leak scan found secret bytes in this many artifacts.
    LeakHit {
        hits: u32,
    },
    /// No check executed or, under `purpose extract`, no required
    /// capture executed (whatever checks did).
    Vacuous,
    Pass,
}

impl Cause {
    /// The exit class this cause raises.
    pub fn exit(self) -> Exit {
        match self {
            Cause::Usage => Exit::Usage,
            Cause::Refused => Exit::Invalid,
            Cause::Interrupted(code) | Cause::Infra(code) => code.class(),
            Cause::Error { .. } => Exit::Error,
            Cause::Fail { .. } | Cause::LeakHit { .. } => Exit::Fail,
            Cause::Vacuous => Exit::Vacuous,
            Cause::Pass => Exit::Pass,
        }
    }

    /// Whether re-running the same document unchanged may end
    /// differently: the cause's code decides, else its exit's default.
    pub fn retryable(self) -> bool {
        if let Cause::Error {
            retry: Some(retry), ..
        } = self
        {
            return retry;
        }
        self.code()
            .map_or_else(|| self.exit().retryable_default(), Code::retryable)
    }

    /// The named code behind the cause, when it has one.
    pub fn code(self) -> Option<Code> {
        match self {
            Cause::Interrupted(code) | Cause::Infra(code) => Some(code),
            Cause::Error { code, .. } | Cause::Fail { code, .. } => code,
            Cause::Vacuous => Some(Code::DynamicVacuous),
            _ => None,
        }
    }
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.exit().name())?;
        match (self, self.code()) {
            (Cause::Error { step, .. } | Cause::Fail { step, .. }, Some(code)) => {
                write!(f, " (step {step} {code})")
            }
            (Cause::Error { step, .. } | Cause::Fail { step, .. }, None) => {
                write!(f, " (step {step})")
            }
            (Cause::LeakHit { hits }, _) => write!(f, " (leak scan hit {hits})"),
            (_, Some(code)) => write!(f, " ({code})"),
            (_, None) => Ok(()),
        }
    }
}

/// Executed-check tallies over a run's steps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    sites: usize,
    executed: usize,
    ok: usize,
    fail: usize,
    warn: usize,
    error: usize,
    not_run: usize,
}

impl Counts {
    /// Check records of any status.
    pub fn sites(&self) -> usize {
        self.sites
    }

    /// Checks that reached evaluation; errored and unreached checks
    /// judged nothing and are excluded.
    pub fn executed(&self) -> usize {
        self.executed
    }

    pub fn ok(&self) -> usize {
        self.ok
    }

    pub fn fail(&self) -> usize {
        self.fail
    }

    pub fn warn(&self) -> usize {
        self.warn
    }

    pub fn error(&self) -> usize {
        self.error
    }

    pub fn not_run(&self) -> usize {
        self.not_run
    }
}

/// What a document declared it is for. The purpose decides what a run
/// must have done to claim anything: a `check` run judged something, an
/// `extract` run captured something. Checks beside an extract run still
/// run and can fail, but they do not stand in for a capture.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// The default: the run needs an executed check.
    #[default]
    Check,
    /// The run needs an executed required capture; an executed check
    /// does not stand in for one.
    Extract,
}

impl Purpose {
    /// The purpose as written in a document and recorded in a run.
    pub fn spelling(self) -> &'static str {
        match self {
            Purpose::Check => "check",
            Purpose::Extract => "extract",
        }
    }

    /// The purpose a spelling names, `None` for any other word.
    pub fn from_spelling(word: &str) -> Option<Self> {
        match word {
            "check" => Some(Purpose::Check),
            "extract" => Some(Purpose::Extract),
            _ => None,
        }
    }
}

impl fmt::Display for Purpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.spelling())
    }
}

/// One run's outcomes.
#[derive(Clone, Debug, Default)]
pub struct Run {
    steps: Vec<Step>,
    cells: Vec<Cell>,
    conditions: Vec<Condition>,
    limitations: Vec<Limitation>,
    leak_hits: u32,
    seq: u64,
    purpose: Purpose,
    captures_executed: usize,
}

impl Run {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_steps(steps: impl IntoIterator<Item = Step>) -> Self {
        let mut run = Self::default();
        for step in steps {
            run.push(step);
        }
        run
    }

    /// Record a step, assigning its event number.
    pub fn push(&mut self, mut step: Step) {
        self.seq += 1;
        step.seq = self.seq;
        self.steps.push(step);
    }

    /// Record a matrix cell and return the index its steps refer to.
    pub fn add_cell(&mut self, mut cell: Cell) -> usize {
        self.seq += 1;
        cell.set_seq(self.seq);
        cell.set_earlier(
            self.cells
                .iter()
                .filter(|earlier| earlier.coords() == cell.coords())
                .count(),
        );
        self.cells.push(cell);
        self.cells.len() - 1
    }

    /// Declare a coverage limitation beside the verdict.
    pub fn declare(&mut self, limitation: Limitation) {
        self.limitations.push(limitation);
    }

    /// Declare what the document is for; the default is `check`.
    pub fn set_purpose(&mut self, purpose: Purpose) {
        self.purpose = purpose;
    }

    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    /// Record that `count` required captures executed: reads with
    /// `as=`, `download`s, `screenshot as=`s or `http save-body=#true`s,
    /// none of them `optional`, that completed.
    pub fn captures_executed_add(&mut self, count: usize) {
        self.captures_executed += count;
    }

    /// How many required captures executed.
    pub fn captures_executed(&self) -> usize {
        self.captures_executed
    }

    pub fn cells(&self) -> &[Cell] {
        &self.cells
    }

    pub fn limitations(&self) -> &[Limitation] {
        &self.limitations
    }

    pub fn leak_hit_count(&self) -> u32 {
        self.leak_hits
    }

    pub fn raise(&mut self, condition: Condition) {
        self.conditions.push(condition);
    }

    /// Record leak-scan hits; a hit fails the run.
    pub fn leak_hits(&mut self, hits: u32) {
        self.leak_hits = self.leak_hits.saturating_add(hits);
    }

    /// Withhold the capture file `rel` from every step that names it.
    pub fn withhold(&mut self, rel: &str) {
        for step in &mut self.steps {
            step.withhold(rel);
        }
    }

    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    pub fn conditions(&self) -> &[Condition] {
        &self.conditions
    }

    pub fn counts(&self) -> Counts {
        let mut counts = Counts::default();
        for step in self.steps.iter().filter(|step| step.check.is_some()) {
            counts.sites += 1;
            if step.executed_check() {
                counts.executed += 1;
            }
            match step.status {
                Status::Ok => counts.ok += 1,
                Status::Fail => counts.fail += 1,
                Status::Warn => counts.warn += 1,
                Status::Error => counts.error += 1,
                Status::NotRun => counts.not_run += 1,
            }
        }
        counts
    }

    /// Every cause the run raised, each exit class once with its first
    /// cause, ordered by precedence. Pass is always raised, ranked last.
    ///
    /// Elisions, limitations, not-run causes, cells and presentation
    /// fields are never inputs here; a record that contradicts itself is
    /// refused instead of computed.
    pub fn causes(&self) -> Result<Vec<Cause>, Unclassifiable> {
        self.consistent()?;
        let mut raised = Vec::new();
        for condition in &self.conditions {
            match condition.cause() {
                Some(cause) => raised.push(cause),
                None => return Err(Unclassifiable::Condition(*condition)),
            }
        }
        for step in &self.steps {
            match step.status {
                Status::Error => raised.push(Cause::Error {
                    step: step.seq as usize,
                    code: step.code,
                    retry: step.retry,
                }),
                Status::Fail => raised.push(Cause::Fail {
                    step: step.seq as usize,
                    code: step.code,
                }),
                Status::Ok | Status::Warn | Status::NotRun => {}
            }
        }
        if self.leak_hits > 0 {
            raised.push(Cause::LeakHit {
                hits: self.leak_hits,
            });
        }
        let judged = match self.purpose {
            Purpose::Check => self.counts().executed > 0,
            Purpose::Extract => self.captures_executed > 0,
        };
        if !judged {
            raised.push(Cause::Vacuous);
        }
        raised.push(Cause::Pass);

        let mut ordered: Vec<Cause> = Vec::new();
        for exit in PRECEDENCE {
            if let Some(cause) = raised.iter().find(|cause| cause.exit() == exit) {
                ordered.push(*cause);
            }
        }
        Ok(ordered)
    }

    fn consistent(&self) -> Result<(), Unclassifiable> {
        consistency::check(self)
    }

    /// The run's verdict: the highest-precedence raised cause, and the
    /// lower-ranked classes it outranked. A leak-scan hit is always
    /// listed, even when a FAIL step represents the fail class.
    pub fn verdict(&self) -> Result<Verdict, Unclassifiable> {
        let mut causes = self.causes()?;
        // Pass is always present, so the list is never empty.
        let winner = causes.remove(0);
        causes.retain(|cause| !matches!(cause, Cause::Pass | Cause::Vacuous));
        let leak = Cause::LeakHit {
            hits: self.leak_hits,
        };
        if self.leak_hits > 0 && winner != leak && !causes.contains(&leak) {
            let at = causes
                .iter()
                .position(|cause| cause.exit() == Exit::Fail)
                .map_or(causes.len(), |at| at + 1);
            causes.insert(at, leak);
        }
        Ok(Verdict {
            winner,
            outranked: causes,
        })
    }
}

/// A run whose records contradict themselves. No verdict is computed
/// for it, because any code would misreport the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unclassifiable {
    /// A condition carries a code of another exit class, such as an
    /// interrupt with a non-signal code.
    Condition(Condition),
    /// A step's code belongs to a class its status does not raise.
    StepCode { step: usize },
    /// A step declares an elision it cannot have made.
    Elision { step: usize },
    /// A not-run cause on a reached step, or one nothing earlier caused.
    NotRunCause { step: usize },
    /// A step names a missing cell, or a cell that did not run.
    StepCell { step: usize },
    /// A cell has no coordinates, or a key no address can carry.
    Cell { cell: usize },
    /// A cell skipped for bail with no earlier cell that failed or
    /// errored.
    BailWithoutFailure { cell: usize },
    /// A cell skipped for infrastructure in a run with no infrastructure
    /// failure.
    InfraSkipWithoutInfra { cell: usize },
    /// A limitation that declares nothing, such as zero truncated items.
    Limitation,
    /// The leak-scan result disagrees with the recorded leak hits.
    LeakScan,
    /// The queue outcome disagrees with the run's conditions: a timeout
    /// without `lease-timeout`, a refusal without an infra condition,
    /// or a grant beside `lease-timeout`.
    QueueOutcome,
}

impl fmt::Display for Unclassifiable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unclassifiable::Condition(condition) => write!(
                f,
                "condition {condition:?} carries a code of another exit class"
            ),
            Unclassifiable::StepCode { step } => write!(
                f,
                "step {step} carries a code of a class its status does not raise"
            ),
            Unclassifiable::Elision { step } => {
                write!(f, "step {step} declares an elision it cannot have made")
            }
            Unclassifiable::NotRunCause { step } => {
                write!(f, "step {step} has a not-run cause that does not hold")
            }
            Unclassifiable::StepCell { step } => write!(
                f,
                "step {step} names a missing cell or one that did not run"
            ),
            Unclassifiable::Cell { cell } => {
                write!(f, "cell {cell} has no coordinates or a malformed key")
            }
            Unclassifiable::BailWithoutFailure { cell } => write!(
                f,
                "cell {cell} is skipped for bail but no earlier cell failed or errored"
            ),
            Unclassifiable::InfraSkipWithoutInfra { cell } => write!(
                f,
                "cell {cell} is skipped for infra but the run raised no infrastructure failure"
            ),
            Unclassifiable::Limitation => f.write_str("a limitation declares nothing"),
            Unclassifiable::LeakScan => {
                f.write_str("the leak-scan result disagrees with the recorded leak hits")
            }
            Unclassifiable::QueueOutcome => {
                f.write_str("the queue outcome disagrees with the run's conditions")
            }
        }
    }
}

impl std::error::Error for Unclassifiable {}

/// A computed verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    winner: Cause,
    outranked: Vec<Cause>,
}

impl Verdict {
    pub fn exit(&self) -> Exit {
        self.winner.exit()
    }

    pub fn cause(&self) -> Cause {
        self.winner
    }

    /// Whether the winning cause may end differently on a re-run.
    pub fn retryable(&self) -> bool {
        self.winner.retryable()
    }

    /// The failing classes the winner outranked, in precedence order.
    /// Vacuity is excluded: it only describes a run that judged nothing.
    pub fn outranked(&self) -> &[Cause] {
        &self.outranked
    }

    /// Which condition won and over what, for example
    /// `error (step 4 locator-zero) over fail`. An outranked leak-scan
    /// hit is named with its count.
    pub fn precedence_reason(&self) -> String {
        let mut reason = self.winner.to_string();
        if !self.outranked.is_empty() {
            let names: Vec<String> = self
                .outranked
                .iter()
                .map(|cause| match cause {
                    Cause::LeakHit { .. } => cause.to_string(),
                    other => other.exit().name().to_owned(),
                })
                .collect();
            reason.push_str(" over ");
            reason.push_str(&names.join(", "));
        }
        reason
    }
}
