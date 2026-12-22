//! The event model: the closed event kinds, the four levels as one
//! cumulative table, and the records the encoders render.

use std::fmt;

use crate::code::Code;
use crate::exit::Exit;
use crate::outcome::{Status, Step, Verdict};
use crate::progress::Progress;
use crate::record::Show;
use crate::summary::Summary;

/// An event kind. The set is closed; new kinds are table rows, not
/// free-form strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// The run summary, emitted once, last.
    Verdict,
    /// A per-step record.
    Step,
    /// A branch, loop or matrix-cell boundary.
    Flow,
    /// Queue progress.
    Queue,
    /// A lease granted, released or revoked.
    Lease,
    /// The resolved browser class.
    Class,
    /// A network event.
    Net,
    /// A locator resolution count.
    Locator,
    /// The page console mirror.
    Console,
    /// Protocol traffic.
    Cdp,
    /// Driver and host internals.
    Driver,
}

impl Kind {
    /// Every kind, in table order.
    pub const ALL: [Kind; 11] = [
        Kind::Verdict,
        Kind::Step,
        Kind::Flow,
        Kind::Queue,
        Kind::Lease,
        Kind::Class,
        Kind::Net,
        Kind::Locator,
        Kind::Console,
        Kind::Cdp,
        Kind::Driver,
    ];

    /// The kind as printed and as the `type` field of a JSON event.
    pub fn spelling(self) -> &'static str {
        [
            "verdict", "step", "flow", "queue", "lease", "class", "net", "locator", "console",
            "cdp", "driver",
        ][self as usize]
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.spelling())
    }
}

/// A verbosity level. Each level is one cumulative event set, defined
/// once as the additions table below.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Level {
    Quiet,
    Steps,
    Trace,
    Debug,
}

impl Level {
    /// Every level, coarsest first.
    pub const ALL: [Level; 4] = [Level::Quiet, Level::Steps, Level::Trace, Level::Debug];

    /// The level when neither a flag nor the environment names one.
    pub const DEFAULT: Level = Level::Steps;

    /// The level as printed and spelled on the command line.
    pub fn spelling(self) -> &'static str {
        ["quiet", "steps", "trace", "debug"][self as usize]
    }

    /// The level a spelling names, or `None`.
    pub fn from_spelling(word: &str) -> Option<Level> {
        Self::ALL.into_iter().find(|level| level.spelling() == word)
    }

    /// What each level adds to the one below it. The whole definition
    /// lives here: a level admits its row plus every row above.
    const ADDITIONS: [(Level, &'static [Grade]); 4] = [
        (Level::Quiet, &[Grade::Verdict, Grade::StepFailing]),
        (
            Level::Steps,
            &[
                Grade::StepReporting,
                Grade::Flow,
                Grade::Queue,
                Grade::Lease,
                Grade::Class,
            ],
        ),
        (
            Level::Trace,
            &[Grade::StepOther, Grade::Net, Grade::Locator],
        ),
        (Level::Debug, &[Grade::Console, Grade::Cdp, Grade::Driver]),
    ];

    /// Whether this level writes an event of the grade.
    pub fn admits(self, grade: Grade) -> bool {
        Self::ADDITIONS
            .iter()
            .take(self as usize + 1)
            .any(|(_, grades)| grades.contains(&grade))
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.spelling())
    }
}

/// A grade inside the cumulative event sets: how finely a level can
/// admit parts of a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Grade {
    Verdict,
    /// A step record whose status is FAIL or error.
    StepFailing,
    /// A reporting-step record: checks, captures, prints,
    /// screenshots, warns and elided actions.
    StepReporting,
    /// Every other step record: successful actions and waits.
    StepOther,
    Flow,
    Queue,
    Lease,
    Class,
    Net,
    Locator,
    Console,
    Cdp,
    Driver,
}

const fn grade_in_one_row_only() -> bool {
    let grades = [
        Grade::Verdict,
        Grade::StepFailing,
        Grade::StepReporting,
        Grade::StepOther,
        Grade::Flow,
        Grade::Queue,
        Grade::Lease,
        Grade::Class,
        Grade::Net,
        Grade::Locator,
        Grade::Console,
        Grade::Cdp,
        Grade::Driver,
    ];
    let mut row = 0;
    while row < Level::ADDITIONS.len() {
        if Level::ADDITIONS[row].0 as usize != row {
            return false;
        }
        row += 1;
    }
    let mut at = 0;
    while at < grades.len() {
        let mut rows = 0;
        let mut level = 0;
        while level < Level::ADDITIONS.len() {
            let row = Level::ADDITIONS[level].1;
            let mut slot = 0;
            while slot < row.len() {
                if row[slot] as usize == grades[at] as usize {
                    rows += 1;
                }
                slot += 1;
            }
            level += 1;
        }
        if rows != 1 {
            return false;
        }
        at += 1;
    }
    true
}

const _: () = assert!(
    grade_in_one_row_only(),
    "level rows must follow level order and every grade must sit in exactly one row, \
     so each level is one cumulative set"
);

/// An output encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Format {
    Text,
    Ndjson,
    Json,
    Agent,
}

impl Format {
    /// Every format, in flag order.
    pub const ALL: [Format; 4] = [Format::Text, Format::Ndjson, Format::Json, Format::Agent];

    /// The format when no flag names one.
    pub const DEFAULT: Format = Format::Text;

    /// The format as spelled on the command line.
    pub fn spelling(self) -> &'static str {
        ["text", "ndjson", "json", "agent"][self as usize]
    }

    /// The format a spelling names, or `None`.
    pub fn from_spelling(word: &str) -> Option<Format> {
        Self::ALL
            .into_iter()
            .find(|format| format.spelling() == word)
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.spelling())
    }
}

/// How a note kind is named. Verdict and step are not notes, so a
/// note can never be built as either.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NoteKind {
    Flow,
    Queue,
    Lease,
    Class,
    Net,
    Locator,
    Console,
    Cdp,
    Driver,
}

impl NoteKind {
    /// Every note kind.
    pub const ALL: [NoteKind; 9] = [
        NoteKind::Flow,
        NoteKind::Queue,
        NoteKind::Lease,
        NoteKind::Class,
        NoteKind::Net,
        NoteKind::Locator,
        NoteKind::Console,
        NoteKind::Cdp,
        NoteKind::Driver,
    ];

    /// The kind as printed and as the `type` field of a JSON event.
    pub fn spelling(self) -> &'static str {
        self.kind().spelling()
    }
}

/// One event on the stream.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Event {
    /// The run or verb verdict, emitted once, last.
    Verdict(Box<VerdictRecord>),
    /// A step record of a run.
    Step(Box<Step>),
    /// A refusal: a reader diagnostic or a plan refusal at `vet`.
    Refusal(Box<Refusal>),
    /// A structured line for the kinds that carry a message.
    Note(Note),
    /// Structured queue or lease progress, live only.
    Progress(Box<Progress>),
}

impl Event {
    pub fn verdict(record: VerdictRecord) -> Event {
        Event::Verdict(Box::new(record))
    }

    pub fn step(step: Step) -> Event {
        Event::Step(Box::new(step))
    }

    pub fn refusal(refusal: Refusal) -> Event {
        Event::Refusal(Box::new(refusal))
    }

    pub fn progress(progress: Progress) -> Event {
        Event::Progress(Box::new(progress))
    }

    pub fn note(kind: NoteKind, text: impl Into<String>) -> Event {
        Event::Note(Note {
            kind,
            text: text.into(),
        })
    }

    /// The event's kind.
    pub fn kind(&self) -> Kind {
        match self {
            Event::Verdict(_) => Kind::Verdict,
            Event::Step(_) | Event::Refusal(_) => Kind::Step,
            Event::Note(note) => note.kind.kind(),
            Event::Progress(progress) => progress.kind(),
        }
    }

    /// The grade the level filter reads.
    pub fn grade(&self) -> Grade {
        match self {
            Event::Verdict(_) => Grade::Verdict,
            // A refusal carries an error status: quiet keeps it, so
            // every level still shows why the document was refused.
            Event::Step(step) => step_grade(step),
            Event::Refusal(_) => Grade::StepFailing,
            Event::Note(note) => note.kind.grade(),
            Event::Progress(progress) => match progress.kind() {
                Kind::Lease => Grade::Lease,
                _ => Grade::Queue,
            },
        }
    }
}

fn step_grade(step: &Step) -> Grade {
    match step.status() {
        Status::Fail | Status::Error => Grade::StepFailing,
        _ if step.is_reporting() => Grade::StepReporting,
        _ => Grade::StepOther,
    }
}

/// A structured line for the message-carrying kinds.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Note {
    pub kind: NoteKind,
    pub text: String,
}

impl NoteKind {
    /// The note kind's event kind.
    pub fn kind(self) -> Kind {
        match self {
            NoteKind::Flow => Kind::Flow,
            NoteKind::Queue => Kind::Queue,
            NoteKind::Lease => Kind::Lease,
            NoteKind::Class => Kind::Class,
            NoteKind::Net => Kind::Net,
            NoteKind::Locator => Kind::Locator,
            NoteKind::Console => Kind::Console,
            NoteKind::Cdp => Kind::Cdp,
            NoteKind::Driver => Kind::Driver,
        }
    }

    /// The note kind's grade.
    pub fn grade(self) -> Grade {
        match self {
            NoteKind::Flow => Grade::Flow,
            NoteKind::Queue => Grade::Queue,
            NoteKind::Lease => Grade::Lease,
            NoteKind::Class => Grade::Class,
            NoteKind::Net => Grade::Net,
            NoteKind::Locator => Grade::Locator,
            NoteKind::Console => Grade::Console,
            NoteKind::Cdp => Grade::Cdp,
            NoteKind::Driver => Grade::Driver,
        }
    }
}

/// A document refusal: a reader diagnostic or a plan refusal. Its code
/// belongs to the refusing layer's vocabulary, not the run-code table.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Refusal {
    /// The document as shown in output, such as `<stdin>`.
    pub source: String,
    pub line: u32,
    pub column: u32,
    pub code: String,
    pub message: String,
    /// The reader's notes on the refusal, such as a near-miss
    /// suggestion; empty for most.
    pub notes: Vec<String>,
}

impl Refusal {
    pub fn new(
        source: impl Into<String>,
        line: u32,
        column: u32,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            source: source.into(),
            line,
            column,
            code: code.into(),
            message: message.into(),
            notes: Vec::new(),
        }
    }

    /// The refusal with the reader's notes beside its message.
    #[must_use]
    pub fn with_notes(mut self, notes: impl IntoIterator<Item = String>) -> Self {
        self.notes.extend(notes);
        self
    }
}

/// A JSON value: what the structured encoders carry.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    /// A JSON number that is not an `i64`, kept as its literal (a
    /// float or a `u64`), so an encoder writes it as a number.
    Number(String),
    Str(String),
    List(Vec<Value>),
    Map(Vec<(String, Value)>),
}

impl Value {
    pub fn str(value: impl Into<String>) -> Value {
        Value::Str(value.into())
    }

    pub fn int(value: i64) -> Value {
        Value::Int(value)
    }

    /// A string, or null.
    pub fn opt_str(value: Option<&str>) -> Value {
        value.map_or(Value::Null, |value| Value::Str(value.to_owned()))
    }
}

/// The verdict event: the exit, why it was reached, the structured
/// fields a machine reads, and the text lines a terminal sees.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct VerdictRecord {
    exit: Exit,
    reason: String,
    retryable: bool,
    fields: Vec<(String, Value)>,
    lines: Vec<String>,
    summary: Option<Box<Summary>>,
}

impl VerdictRecord {
    pub fn new(exit: Exit) -> Self {
        Self {
            exit,
            reason: String::new(),
            retryable: exit.retryable_default(),
            fields: Vec::new(),
            lines: Vec::new(),
            summary: None,
        }
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = reason.into();
        self
    }

    /// Names the code behind the verdict: writes the `code` field and
    /// takes the code's retry flag over the exit's default.
    pub fn with_code(mut self, code: Code) -> Self {
        self.retryable = code.retryable();
        self.with_field("code", Value::str(code.spelling()))
    }

    /// Carries another record's flag over, for a verdict rebuilt
    /// around it.
    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    pub fn with_field(mut self, name: impl Into<String>, value: Value) -> Self {
        self.fields.push((name.into(), value));
        self
    }

    pub fn with_line(mut self, line: impl Into<String>) -> Self {
        self.lines.push(line.into());
        self
    }

    /// Everything the summary holds, for the run verb and the replay
    /// suite.
    /// The verdict of a judged run. The json encoders render the
    /// nested summary; the text encoder prints the reason and the
    /// summary lines.
    pub fn from_summary(verdict: &Verdict, summary: &Summary) -> Self {
        // The exit and reason are common to every verdict; the summary
        // carries the rest, so no field is written twice.
        let mut record = Self::new(verdict.exit()).with_reason(verdict.precedence_reason());
        record.retryable = verdict.retryable();
        let checks = summary.counts.checks;
        let not_run = summary.not_run;
        let elisions = summary.elisions;
        record = record
            .with_line(format!(
                "checks: {} executed / {} sites; {} not run",
                checks.executed(),
                checks.sites(),
                not_run.branch + not_run.aborted_page + not_run.bail + not_run.unattributed
            ))
            .with_line(format!(
                "elisions: optional misses {}; duration waits {} (Σ {} ms); eval uses {}; \
                 matrix cells skipped {} of {}",
                elisions.optional_misses,
                elisions.duration_waits,
                elisions.duration_wait_ms,
                elisions.eval_uses,
                elisions.cells_skipped,
                elisions.cells,
            ))
            .with_line(if summary.limits.is_empty() {
                "limits: none".to_owned()
            } else {
                let list: Vec<String> = summary.limits.iter().map(ToString::to_string).collect();
                format!("limits: {}", list.join("; "))
            });
        if summary.purpose == crate::outcome::Purpose::Extract {
            // An extraction judges by what it captured: its tally leads
            // the verdict as the check tally does a check run's.
            record.lines.insert(
                1,
                format!(
                    "captures: {} executed; purpose extract",
                    summary.captures_executed
                ),
            );
        }
        record.summary = Some(Box::new(summary.clone()));
        record
    }

    /// The exit the verdict reports.
    pub fn exit(&self) -> Exit {
        self.exit
    }

    /// Why this exit was reached, as one clause.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Whether re-running the same document unchanged may end
    /// differently: the cause lies in the host, the transport or the
    /// queue.
    pub fn retryable(&self) -> bool {
        self.retryable
    }

    /// The reason, mutably, for the redaction funnel.
    pub(crate) fn reason_mut(&mut self) -> &mut String {
        &mut self.reason
    }

    /// The text lines after the verdict line.
    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// The text lines, mutably, for the redaction funnel.
    pub(crate) fn lines_mut(&mut self) -> &mut [String] {
        &mut self.lines
    }

    /// The structured fields beyond the common ones.
    pub fn fields(&self) -> &[(String, Value)] {
        &self.fields
    }

    /// The structured fields, mutably, for the redaction funnel.
    pub(crate) fn fields_mut(&mut self) -> &mut [(String, Value)] {
        &mut self.fields
    }

    /// The run summary, when the verdict judged a run.
    pub fn summary(&self) -> Option<&Summary> {
        self.summary.as_deref()
    }

    /// Sets the summary's `meters`, once the grant is released; a
    /// verdict without a summary has none.
    pub fn set_meters(&mut self, meters: Option<crate::meters::Meters>) {
        if let Some(summary) = self.summary.as_deref_mut() {
            summary.meters = meters;
        }
    }

    /// Sets the summary's `cache_key`, once the run is decided; a
    /// verdict without a summary has none.
    pub fn set_cache_key(&mut self, key: Option<String>) {
        if let Some(summary) = self.summary.as_deref_mut() {
            summary.cache_key = key;
        }
    }

    /// Sets the summary's `artifact_dir`, the run's own directory; a
    /// verdict without a summary has none.
    pub fn set_artifact_dir(&mut self, dir: &std::path::Path) {
        if let Some(summary) = self.summary.as_deref_mut() {
            summary.artifact_dir = Some(dir.to_owned());
        }
    }

    /// Sets the summary's `browser`, once the run is decided; a verdict
    /// without a summary has none.
    pub fn set_browser(&mut self, browser: Option<crate::summary::BrowserId>) {
        if let Some(summary) = self.summary.as_deref_mut() {
            summary.browser = browser;
        }
    }

    /// The run summary, mutably, for the redaction funnel.
    pub(crate) fn summary_mut(&mut self) -> Option<&mut Summary> {
        self.summary.as_deref_mut()
    }
}

/// How the text encoding shows a capture value.
pub(crate) fn shown_value(show: Show, value: &str) -> String {
    match show {
        Show::Value | Show::Table | Show::Path => value.to_owned(),
        Show::Json => crate::json::quoted(value),
        Show::None => String::new(),
    }
}
