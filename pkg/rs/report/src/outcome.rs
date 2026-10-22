//! The outcome model: step outcomes and run-level conditions in, one
//! verdict out.

use std::fmt;

use crate::code::Code;
use crate::exit::{Exit, PRECEDENCE};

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
    /// A `repeat … until`: ok when the condition held, FAIL when the
    /// loop exhausted; both count.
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

/// One step's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    status: Status,
    check: Option<Check>,
    code: Option<Code>,
}

impl Step {
    pub fn new(status: Status, check: Option<Check>) -> Self {
        Self {
            status,
            check,
            code: None,
        }
    }

    /// The named code explaining a FAIL, warn or error.
    #[must_use]
    pub fn with_code(mut self, code: Code) -> Self {
        self.code = Some(code);
        self
    }

    pub fn status(&self) -> Status {
        self.status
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
    /// The first errored step, by index.
    Error {
        step: usize,
        code: Option<Code>,
    },
    /// The first failed step, by index.
    Fail {
        step: usize,
        code: Option<Code>,
    },
    /// The leak scan found secret bytes in this many artifacts.
    LeakHit {
        hits: u32,
    },
    /// Check sites existed but none executed.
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
    executed: usize,
    ok: usize,
    fail: usize,
    warn: usize,
    error: usize,
    not_run: usize,
}

impl Counts {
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

/// One run's outcomes.
#[derive(Clone, Debug, Default)]
pub struct Run {
    steps: Vec<Step>,
    conditions: Vec<Condition>,
    leak_hits: u32,
}

impl Run {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_steps(steps: impl IntoIterator<Item = Step>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
            ..Self::default()
        }
    }

    pub fn push(&mut self, step: Step) {
        self.steps.push(step);
    }

    pub fn raise(&mut self, condition: Condition) {
        self.conditions.push(condition);
    }

    /// Record leak-scan hits; a hit fails the run.
    pub fn leak_hits(&mut self, hits: u32) {
        self.leak_hits = self.leak_hits.saturating_add(hits);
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
    pub fn causes(&self) -> Result<Vec<Cause>, Unclassifiable> {
        let mut raised = Vec::new();
        for condition in &self.conditions {
            match condition.cause() {
                Some(cause) => raised.push(cause),
                None => return Err(Unclassifiable(*condition)),
            }
        }
        for (index, step) in self.steps.iter().enumerate() {
            match step.status {
                Status::Error => raised.push(Cause::Error {
                    step: index,
                    code: step.code,
                }),
                Status::Fail => raised.push(Cause::Fail {
                    step: index,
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
        if self.counts().executed == 0 {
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

    /// The run's verdict: the highest-precedence raised cause, and the
    /// lower-ranked classes it outranked.
    pub fn verdict(&self) -> Result<Verdict, Unclassifiable> {
        let mut causes = self.causes()?;
        // Pass is always present, so the list is never empty.
        let winner = causes.remove(0);
        causes.retain(|cause| !matches!(cause, Cause::Pass | Cause::Vacuous));
        Ok(Verdict {
            winner,
            outranked: causes,
        })
    }
}

/// A condition whose code belongs to another exit class, such as an
/// interrupt carrying a non-signal code. No verdict is computed for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unclassifiable(pub Condition);

impl fmt::Display for Unclassifiable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "condition {:?} carries a code of another exit class",
            self.0
        )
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

    /// The failing classes the winner outranked, in precedence order.
    /// Vacuity is excluded: it only describes a run that judged nothing.
    pub fn outranked(&self) -> &[Cause] {
        &self.outranked
    }

    /// Which condition won and over what, for example
    /// `error (step 4 locator-zero) over fail`.
    pub fn precedence_reason(&self) -> String {
        let mut reason = self.winner.to_string();
        if !self.outranked.is_empty() {
            let names: Vec<&str> = self.outranked.iter().map(|c| c.exit().name()).collect();
            reason.push_str(" over ");
            reason.push_str(&names.join(", "));
        }
        reason
    }
}
