//! The agent encoder: compact per-step verdict lines and one final
//! summary JSON object, both on stdout, so a caller reads the verdict
//! from stdout alone; every note and progress line goes to stderr.

use std::io::{self, Write};

use crate::event::{Event, Refusal, VerdictRecord};
use crate::outcome::Status;
use crate::record::Expected;
use crate::text::contained;

/// Write one event at agent width. Step records and refusals — the
/// failure context — go to stdout; notes and progress go to stderr, so
/// stdout is only verdict lines and the final summary object.
pub(crate) fn encode(event: &Event, out: &mut impl Write, err: &mut impl Write) -> io::Result<()> {
    match event {
        Event::Step(step) => writeln!(out, "{}", contained(&step_line(step))),
        Event::Refusal(refusal) => writeln!(out, "{}", refusal_line(refusal)),
        Event::Note(note) => writeln!(err, "{} {}", note.kind.spelling(), contained(&note.text)),
        Event::Progress(progress) => {
            writeln!(
                err,
                "{} {}",
                progress.kind().spelling(),
                contained(&progress.text())
            )
        }
        // The verdict never streams as a line: `summary_line` renders it
        // once, when the stream closes.
        Event::Verdict(_) => Ok(()),
    }
}

/// Whether the summary object needs the event: a failing step, a
/// refusal, or any step that persisted an artifact. Everything else the
/// verdict and the counts already carry.
pub(crate) fn retains(event: &Event) -> bool {
    match event {
        Event::Step(step) => {
            matches!(step.status(), Status::Fail | Status::Error)
                || !step.detail().artifacts.is_empty()
        }
        Event::Refusal(_) => true,
        _ => false,
    }
}

/// The stream's last line: the verdict and the summary as one JSON
/// object, carrying the exit, the counts, the failing steps with their
/// expected and actual operands, the durations and the artifact paths.
pub(crate) fn summary_line(verdict: &Event, retained: &[Event]) -> String {
    let Event::Verdict(record) = verdict else {
        return String::new();
    };
    crate::json::versioned(crate::json::encode_value(&summary_value(record, retained)))
}

fn summary_value(record: &VerdictRecord, retained: &[Event]) -> crate::event::Value {
    use crate::event::Value;

    let mut object: Vec<(String, Value)> = vec![
        (
            "code".to_owned(),
            Value::int(i64::from(record.exit().code())),
        ),
        ("exit".to_owned(), Value::str(record.exit().name())),
        ("reason".to_owned(), Value::str(record.reason())),
        ("retryable".to_owned(), Value::Bool(record.retryable())),
    ];
    for (name, value) in record.fields() {
        // `code` is the exit's number here.
        let name = if name == "code" { "reason_code" } else { name };
        object.push((name.to_owned(), value.clone()));
    }
    if let Some(summary) = record.summary() {
        let checks = summary.counts.checks;
        object.extend([
            ("runid".to_owned(), Value::str(summary.runid.clone())),
            ("class".to_owned(), Value::opt_str(summary.class.as_deref())),
            ("purpose".to_owned(), Value::str(summary.purpose.spelling())),
            (
                "counts".to_owned(),
                Value::Map(vec![
                    (
                        "checks".to_owned(),
                        Value::Map(vec![
                            ("sites".to_owned(), Value::int(checks.sites() as i64)),
                            ("executed".to_owned(), Value::int(checks.executed() as i64)),
                            ("ok".to_owned(), Value::int(checks.ok() as i64)),
                            ("fail".to_owned(), Value::int(checks.fail() as i64)),
                            ("warn".to_owned(), Value::int(checks.warn() as i64)),
                            ("error".to_owned(), Value::int(checks.error() as i64)),
                            ("not_run".to_owned(), Value::int(checks.not_run() as i64)),
                        ]),
                    ),
                    ("steps".to_owned(), Value::int(summary.counts.steps as i64)),
                    (
                        "captures".to_owned(),
                        Value::int(summary.counts.captures as i64),
                    ),
                    (
                        "captures_executed".to_owned(),
                        Value::int(summary.captures_executed as i64),
                    ),
                ]),
            ),
            (
                "durations".to_owned(),
                Value::Map(vec![
                    ("run_ms".to_owned(), Value::int(summary.duration_ms as i64)),
                    ("queued_ms".to_owned(), Value::int(summary.queued_ms as i64)),
                ]),
            ),
            (
                "artifact_dir".to_owned(),
                Value::opt_str(
                    summary
                        .artifact_dir
                        .as_deref()
                        .map(|dir| dir.to_string_lossy().into_owned())
                        .as_deref(),
                ),
            ),
        ]);
    }
    let mut artifacts = Vec::new();
    let mut failing = Vec::new();
    for event in retained {
        match event {
            Event::Step(step) => {
                let detail = step.detail();
                for artifact in &detail.artifacts {
                    artifacts.push(Value::str(artifact.path.to_string_lossy().into_owned()));
                }
                if !matches!(step.status(), Status::Fail | Status::Error) {
                    continue;
                }
                failing.push(Value::Map(vec![
                    ("seq".to_owned(), Value::int(step.seq() as i64)),
                    (
                        "path".to_owned(),
                        Value::str(if detail.path.is_empty() {
                            "step"
                        } else {
                            &detail.path
                        }),
                    ),
                    ("label".to_owned(), Value::opt_str(detail.label.as_deref())),
                    (
                        "code".to_owned(),
                        step.code()
                            .map_or(Value::Null, |code| Value::str(code.spelling())),
                    ),
                    (
                        "observed".to_owned(),
                        Value::opt_str(step.observed_shown().as_deref()),
                    ),
                    (
                        "expected".to_owned(),
                        detail.expected.as_ref().map_or(Value::Null, expected_value),
                    ),
                    (
                        "duration_ms".to_owned(),
                        detail
                            .duration_ms
                            .map_or(Value::Null, |ms| Value::int(ms as i64)),
                    ),
                    (
                        "artifacts".to_owned(),
                        Value::List(
                            detail
                                .artifacts
                                .iter()
                                .map(|artifact| {
                                    Value::str(artifact.path.to_string_lossy().into_owned())
                                })
                                .collect(),
                        ),
                    ),
                ]));
            }
            Event::Refusal(refusal) => failing.push(refusal_value(refusal)),
            _ => {}
        }
    }
    object.push(("failing".to_owned(), Value::List(failing)));
    object.push(("artifacts".to_owned(), Value::List(artifacts)));
    Value::Map(object)
}

fn expected_value(expected: &Expected) -> crate::event::Value {
    use crate::event::Value;

    Value::Map(vec![
        ("op".to_owned(), Value::str(expected.op.clone())),
        ("value".to_owned(), Value::str(expected.shown())),
        ("tol".to_owned(), Value::opt_str(expected.tol.as_deref())),
    ])
}

fn refusal_value(refusal: &Refusal) -> crate::event::Value {
    use crate::event::Value;

    let mut fields = vec![
        ("source".to_owned(), Value::str(refusal.source.clone())),
        ("line".to_owned(), Value::int(i64::from(refusal.line))),
        ("column".to_owned(), Value::int(i64::from(refusal.column))),
        ("code".to_owned(), Value::str(refusal.code.clone())),
        ("message".to_owned(), Value::str(refusal.message.clone())),
    ];
    if !refusal.notes.is_empty() {
        let notes = refusal.notes.iter().cloned().map(Value::str).collect();
        fields.push(("notes".to_owned(), Value::List(notes)));
    }
    Value::Map(fields)
}

/// The steps that act on the page.
const ACTIONS: &[&str] = &[
    "click",
    "fill",
    "press",
    "hover",
    "focus",
    "blur",
    "check",
    "uncheck",
    "select",
    "upload",
    "scroll",
    "tap",
    "wheel",
    "mouse-path",
];

/// One step as one compact line: path, label, verdict, duration; a
/// failing step appends its code, actual and expected operands and
/// artifact paths inline, so one read replaces a diagnosis round.
fn step_line(step: &crate::outcome::Step) -> String {
    let detail = step.detail();
    let path = if detail.path.is_empty() {
        format!("step/{}", step.seq())
    } else {
        detail.path.clone()
    };
    let subject = detail.label.clone().unwrap_or_else(|| detail.node.clone());
    let mut line = format!(
        "{} {} {} {}ms",
        path,
        subject,
        step.status().spelling(),
        detail.duration_ms.unwrap_or(0),
    );
    if !matches!(step.status(), Status::Fail | Status::Error) {
        // An action marked for the reader did something else, or more,
        // than its name says: a click another element got.
        if step.is_reporting()
            && detail.capture.is_none()
            && detail.show.is_none()
            && step.status() == Status::Ok
            && ACTIONS.contains(&detail.node.as_str())
            && let Some(observed) = step.observed_shown()
        {
            line.push_str(" :: ");
            line.push_str(&observed);
        }
        return line;
    }
    let mut segments: Vec<String> = Vec::new();
    if let Some(code) = step.code() {
        segments.push(code.spelling().to_owned());
    }
    match (step.observed_shown(), &detail.expected) {
        (Some(observed), Some(expected)) => {
            segments.push(format!("{observed} {} {}", expected.op, expected.shown()));
        }
        (Some(observed), None) => segments.push(observed.into_owned()),
        (None, _) => {}
    }
    for artifact in &detail.artifacts {
        segments.push(format!("artifact={}", artifact.path.display()));
    }
    if !segments.is_empty() {
        line.push_str(" :: ");
        line.push_str(&segments.join(" :: "));
    }
    line
}

fn refusal_line(refusal: &Refusal) -> String {
    format!(
        "refusal {}:{}:{} {} {}{}",
        refusal.source,
        refusal.line,
        refusal.column,
        refusal.code,
        refusal.message,
        refusal
            .notes
            .iter()
            .map(|note| format!(" (note: {note})"))
            .collect::<String>()
    )
}
