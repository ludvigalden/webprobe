//! The structured encoders: one object per event for ndjson, one
//! document at the end for json.

use std::fmt::Write as _;
use std::io::{self, Write};

use crate::SCHEMA_VERSION;
use crate::event::{Event, Value};

/// One event as a versioned ndjson line, with its newline. Every line
/// carries the version itself: a truncated stream still identifies
/// its schema.
pub(crate) fn ndjson_line(event: &Event) -> Vec<u8> {
    let mut line = versioned(event_object(event));
    line.push('\n');
    line.into_bytes()
}

/// One event as a versioned ndjson line on a writer.
pub(crate) fn write_ndjson(event: &Event, out: &mut impl Write) -> io::Result<()> {
    out.write_all(&ndjson_line(event))
}

/// The json document: one verdict, then every retained event, under
/// the tree's schema version.
pub(crate) fn document(verdict: &Event, retained: &[Event]) -> String {
    versioned(document_bare(verdict, retained))
}

/// The json document plus its newline, the exact bytes a
/// `--format json` stream writes.
pub(crate) fn document_bytes(verdict: &Event, retained: &[Event]) -> Vec<u8> {
    let mut bytes = document(verdict, retained).into_bytes();
    bytes.push(b'\n');
    bytes
}

/// The schema version stamped ahead of an object's own fields.
pub(crate) fn versioned(object: String) -> String {
    let fields = &object[1..object.len() - 1];
    let separator = if fields.is_empty() { "" } else { "," };
    format!("{{\"schemaVersion\":{SCHEMA_VERSION}{separator}{fields}}}")
}

fn document_bare(verdict: &Event, retained: &[Event]) -> String {
    let mut doc = String::from("{\"events\":[");
    for (index, event) in retained.iter().enumerate() {
        if index > 0 {
            doc.push(',');
        }
        doc.push_str(&event_object(event));
    }
    doc.push_str("],\"verdict\":");
    doc.push_str(&event_object(verdict));
    doc.push('}');
    doc
}

/// One event as an ndjson object line, without the newline or the
/// schema-version prefix: the framing another wire adds around it.
pub fn bare_object(event: &Event) -> String {
    event_object(event)
}

/// The run summary as one JSON object, the same encoding the verdict
/// event nests, for a wire that frames it itself.
pub fn summary_object(summary: &crate::summary::Summary) -> String {
    encode_value(&summary_value(summary))
}

/// One scope's meters as a JSON object, for a wire that frames its own
/// record, like [`summary_object`].
pub fn meters_object(meters: &crate::meters::Meters) -> String {
    encode_value(&meters.value())
}

/// One event as an ndjson object line, without the newline. Queue and
/// lease events are inlined here; the json document drops them.
pub(crate) fn event_object(event: &Event) -> String {
    let mut object = Object::new();
    match event {
        Event::Verdict(record) => {
            object.raw_field("type", &quoted("verdict"));
            object.number_field("exit_code", i64::from(record.exit().code()));
            object.field("exit_name", Value::str(record.exit().name()));
            object.field("reason", Value::str(record.reason()));
            object.field("retryable", Value::Bool(record.retryable()));
            for (name, value) in record.fields() {
                object.field(name, value.clone());
            }
            if let Some(summary) = record.summary() {
                object.field("summary", summary_value(summary));
            }
        }
        Event::Step(step) => {
            object.raw_field("type", &quoted("step"));
            let detail = step.detail();
            object.number_field("seq", step.seq() as i64);
            object.field(
                "path",
                Value::opt_str(Some(if detail.path.is_empty() {
                    "step"
                } else {
                    &detail.path
                })),
            );
            object.field(
                "line",
                detail
                    .line
                    .map_or(Value::Null, |line| Value::int(i64::from(line))),
            );
            object.field("node", Value::opt_str(Some(&detail.node)));
            object.field("label", Value::opt_str(detail.label.as_deref()));
            object.field("status", Value::str(step.status().spelling()));
            object.field(
                "code",
                step.code()
                    .map_or(Value::Null, |code| Value::str(code.spelling())),
            );
            object.field("observed", Value::opt_str(detail.observed.as_deref()));
            if detail.capture.is_some() {
                object.field("observed_truncated", Value::Bool(detail.observed_truncated));
            }
            object.field(
                "expected",
                detail.expected.as_ref().map_or(Value::Null, |expected| {
                    Value::Map(vec![
                        ("op".to_owned(), Value::str(expected.op.clone())),
                        ("value".to_owned(), Value::str(expected.value.clone())),
                        ("tol".to_owned(), Value::opt_str(expected.tol.as_deref())),
                    ])
                }),
            );
            object.field(
                "capture",
                detail.capture.as_ref().map_or(Value::Null, |capture| {
                    Value::Map(vec![
                        ("as".to_owned(), Value::str(capture.name.clone())),
                        ("type".to_owned(), Value::str(capture.kind.clone())),
                        ("secret".to_owned(), Value::Bool(capture.secret)),
                    ])
                }),
            );
            object.field(
                "show",
                detail
                    .show
                    .map_or(Value::Null, |show| Value::str(show.spelling())),
            );
            object.field(
                "elisions",
                Value::List(
                    step.elisions()
                        .iter()
                        .map(|elision| Value::str(elision.to_string()))
                        .collect(),
                ),
            );
            object.field(
                "artifacts",
                Value::List(
                    detail
                        .artifacts
                        .iter()
                        .map(|artifact| {
                            let mut fields = vec![
                                ("kind".to_owned(), Value::str(artifact.kind.spelling())),
                                (
                                    "path".to_owned(),
                                    Value::str(artifact.path.to_string_lossy().into_owned()),
                                ),
                                ("rel".to_owned(), Value::str(artifact.rel.clone())),
                                ("sha256".to_owned(), Value::str(artifact.sha256.clone())),
                                ("bytes".to_owned(), Value::int(artifact.bytes as i64)),
                                (
                                    "media_type".to_owned(),
                                    Value::opt_str(artifact.media_type.as_deref()),
                                ),
                            ];
                            // A saved jar's digest is the file's, so a host can
                            // tell a changed jar from an unchanged one before it
                            // stores the jar again; it equals `sha256`.
                            if artifact.kind == crate::record::ArtifactKind::CookieJar {
                                fields.push((
                                    "jar_sha256".to_owned(),
                                    Value::str(artifact.sha256.clone()),
                                ));
                            }
                            if let Some(download) = &artifact.download {
                                fields.push((
                                    "url".to_owned(),
                                    Value::opt_str(download.url.as_deref()),
                                ));
                                fields.push((
                                    "suggested_name".to_owned(),
                                    Value::opt_str(download.suggested_name.as_deref()),
                                ));
                            }
                            Value::Map(fields)
                        })
                        .collect(),
                ),
            );
            object.number_field("started_ms", detail.started_ms as i64);
            object.field(
                "duration_ms",
                detail
                    .duration_ms
                    .map_or(Value::Null, |ms| Value::int(ms as i64)),
            );
            object.field("class", Value::opt_str(detail.class.as_deref()));
            if let Some(via) = detail.provider_via {
                object.field("provider_via", Value::str(via));
            }
            if let Some(cause) = step.not_run_cause() {
                object.field("not_run", Value::str(cause.spelling()));
            }
        }
        Event::Refusal(refusal) => {
            object.raw_field("type", &quoted("step"));
            object.raw_field("status", &quoted("error"));
            object.field("code", Value::str(refusal.code.clone()));
            object.field("source", Value::str(refusal.source.clone()));
            object.number_field("line", i64::from(refusal.line));
            object.number_field("column", i64::from(refusal.column));
            object.field("message", Value::str(refusal.message.clone()));
            if !refusal.notes.is_empty() {
                let notes = refusal.notes.iter().cloned().map(Value::str).collect();
                object.field("notes", Value::List(notes));
            }
        }
        Event::Note(note) => {
            object.raw_field("type", &quoted(note.kind.spelling()));
            object.field("message", Value::str(note.text.clone()));
        }
        Event::Progress(progress) => progress_fields(progress, &mut object),
    }
    object.finish()
}

/// The progress payload: `type` and `event`, then the event's own
/// fields. Counters are numbers; ids and names are strings.
fn progress_fields(progress: &crate::progress::Progress, object: &mut Object) {
    use crate::progress::{LeaseProgress, Progress, QueueProgress};

    object.raw_field("type", &quoted(progress.kind().spelling()));
    object.field("event", Value::str(progress.event_name()));
    let count = |n: u64| Value::int(i64::try_from(n).unwrap_or(i64::MAX));
    match progress {
        Progress::Queue(QueueProgress::Position {
            position,
            ahead_of,
            budget,
        }) => {
            object.field("position", count(*position));
            object.field(
                "ahead_of",
                Value::List(
                    ahead_of
                        .iter()
                        .map(|waiter| {
                            Value::Map(vec![
                                ("label".to_owned(), Value::str(waiter.label.clone())),
                                ("purpose".to_owned(), Value::str(waiter.purpose.clone())),
                                ("class".to_owned(), Value::str(waiter.class.clone())),
                            ])
                        })
                        .collect(),
                ),
            );
            object.field("budget", Value::opt_str(budget.as_deref()));
        }
        Progress::Queue(QueueProgress::Backfilled { by, count: n }) => {
            object.field("by", Value::str(by.clone()));
            object.field("count", count(*n));
        }
        Progress::Queue(QueueProgress::Granted { id, queued_ms }) => {
            object.field("id", Value::str(id.clone()));
            object.field("queued_ms", count(*queued_ms));
        }
        Progress::Queue(QueueProgress::Refused { code, message }) => {
            object.field("code", Value::str(code.clone()));
            object.field("message", Value::str(message.clone()));
        }
        Progress::Queue(QueueProgress::Timeout { waited_ms }) => {
            object.field("waited_ms", count(*waited_ms));
        }
        Progress::Lease(
            LeaseProgress::Granted { id }
            | LeaseProgress::Released { id }
            | LeaseProgress::Revoked { id },
        ) => object.field("id", Value::str(id.clone())),
    }
}

/// A JSON string, escaped.
pub(crate) fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if (character as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", character as u32);
            }
            character => out.push(character),
        }
    }
    out.push('"');
    out
}

/// One object under construction, so fields stay in written order.
struct Object {
    parts: Vec<String>,
}

impl Object {
    fn new() -> Self {
        Self { parts: Vec::new() }
    }

    fn field(&mut self, name: &str, value: Value) {
        self.raw_field(name, &encode_value(&value));
    }

    fn raw_field(&mut self, name: &str, raw: &str) {
        self.parts.push(format!("{}:{}", quoted(name), raw));
    }

    fn number_field(&mut self, name: &str, number: i64) {
        self.raw_field(name, &number.to_string());
    }

    fn finish(self) -> String {
        format!("{{{}}}", self.parts.join(","))
    }
}

/// A value as JSON.
pub(crate) fn encode_value(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(value) => value.to_string(),
        Value::Int(value) => value.to_string(),
        Value::Number(literal) => literal.clone(),
        Value::Str(value) => quoted(value),
        Value::List(values) => {
            let items: Vec<String> = values.iter().map(encode_value).collect();
            format!("[{}]", items.join(","))
        }
        Value::Map(pairs) => {
            let items: Vec<String> = pairs
                .iter()
                .map(|(name, value)| format!("{}:{}", quoted(name), encode_value(value)))
                .collect();
            format!("{{{}}}", items.join(","))
        }
    }
}

/// The run summary as a nested object, so the document carries the
/// same facts the text lines show.
fn summary_value(summary: &crate::summary::Summary) -> Value {
    use crate::summary::{CellReport, Declared, Grant, LeakScan};

    fn grant_value(grant: &Grant) -> Value {
        Value::Map(vec![
            ("id".to_owned(), Value::str(grant.id.clone())),
            (
                "reservation".to_owned(),
                Value::str(grant.reservation.clone()),
            ),
            (
                "peak_mem_mib".to_owned(),
                Value::int(grant.peak_mem_mib as i64),
            ),
            (
                "cpu_smoothed_permille".to_owned(),
                Value::int(i64::from(grant.cpu_smoothed_permille)),
            ),
        ])
    }

    fn declared_value(entry: &Declared) -> Value {
        Value::Map(vec![
            ("seq".to_owned(), Value::int(entry.seq as i64)),
            ("path".to_owned(), Value::str(entry.path.clone())),
            ("elision".to_owned(), Value::str(entry.elision.to_string())),
        ])
    }

    fn cell_value(cell: &CellReport) -> Value {
        let checks = &cell.checks;
        Value::Map(vec![
            ("seq".to_owned(), Value::int(cell.seq as i64)),
            ("id".to_owned(), Value::str(cell.id.clone())),
            ("status".to_owned(), Value::str(cell.status.spelling())),
            (
                "elision".to_owned(),
                cell.elision
                    .as_ref()
                    .map_or(Value::Null, |elision| Value::str(elision.to_string())),
            ),
            (
                "checks_executed".to_owned(),
                Value::int(checks.executed() as i64),
            ),
            ("vacuous".to_owned(), Value::Bool(cell.vacuous)),
        ])
    }

    let checks = summary.counts.checks;
    let not_run = summary.not_run;
    let elisions = summary.elisions;
    let leak = match summary.leak_scan {
        None => Value::Null,
        Some(LeakScan::Clean) => Value::str("clean"),
        Some(LeakScan::NotApplicable) => Value::str("not-applicable"),
        Some(LeakScan::Hit(hits)) => Value::str(format!("hit({hits})")),
    };
    Value::Map(vec![
        ("runid".to_owned(), Value::str(summary.runid.clone())),
        ("class".to_owned(), Value::opt_str(summary.class.as_deref())),
        (
            "class_source".to_owned(),
            Value::opt_str(summary.class_source.as_deref()),
        ),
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
            "not_run".to_owned(),
            Value::Map(vec![
                ("branch".to_owned(), Value::int(not_run.branch as i64)),
                (
                    "aborted_page".to_owned(),
                    Value::int(not_run.aborted_page as i64),
                ),
                ("bail".to_owned(), Value::int(not_run.bail as i64)),
                (
                    "unattributed".to_owned(),
                    Value::int(not_run.unattributed as i64),
                ),
            ]),
        ),
        (
            "elisions".to_owned(),
            Value::Map(vec![
                (
                    "duration_waits".to_owned(),
                    Value::int(elisions.duration_waits as i64),
                ),
                (
                    "duration_wait_ms".to_owned(),
                    Value::int(elisions.duration_wait_ms as i64),
                ),
                (
                    "optional_misses".to_owned(),
                    Value::int(elisions.optional_misses as i64),
                ),
                (
                    "eval_uses".to_owned(),
                    Value::int(elisions.eval_uses as i64),
                ),
                (
                    "init_scripts".to_owned(),
                    Value::int(elisions.init_scripts as i64),
                ),
                (
                    "cells_skipped".to_owned(),
                    Value::int(elisions.cells_skipped as i64),
                ),
                ("cells".to_owned(), Value::int(elisions.cells as i64)),
            ]),
        ),
        (
            "declared".to_owned(),
            Value::List(summary.declared.iter().map(declared_value).collect()),
        ),
        (
            "cells".to_owned(),
            Value::List(summary.cells.iter().map(cell_value).collect()),
        ),
        (
            "limits".to_owned(),
            Value::List(
                summary
                    .limits
                    .iter()
                    .map(ToString::to_string)
                    .map(Value::Str)
                    .collect(),
            ),
        ),
        (
            "suspect_zero_duration".to_owned(),
            Value::List(
                summary
                    .suspect_zero_duration
                    .iter()
                    .map(|seq| Value::int(*seq as i64))
                    .collect(),
            ),
        ),
        (
            "duration_ms".to_owned(),
            Value::int(summary.duration_ms as i64),
        ),
        ("queued_ms".to_owned(), Value::int(summary.queued_ms as i64)),
        (
            "queue_outcome".to_owned(),
            summary
                .queue_outcome
                .map_or(Value::Null, |outcome| Value::str(outcome.spelling())),
        ),
        (
            "grant".to_owned(),
            summary.grant.as_ref().map_or(Value::Null, grant_value),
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
        (
            "input_sha256".to_owned(),
            Value::opt_str(summary.input_sha256.as_deref()),
        ),
        ("leak_scan".to_owned(), leak),
        (
            "secrets_bound".to_owned(),
            summary
                .secrets_bound
                .map_or(Value::Null, |bound| Value::int(i64::from(bound))),
        ),
        (
            "jar_fingerprint".to_owned(),
            summary.jar_fingerprint.as_ref().map_or(Value::Null, |jar| {
                Value::List(jar.iter().map(|entry| Value::str(entry.clone())).collect())
            }),
        ),
        (
            "captures".to_owned(),
            Value::List(summary.captures.iter().map(capture_value).collect()),
        ),
        (
            "meters".to_owned(),
            summary
                .meters
                .as_ref()
                .map_or(Value::Null, crate::meters::Meters::value),
        ),
        (
            "cache_key".to_owned(),
            Value::opt_str(summary.cache_key.as_deref()),
        ),
        (
            "browser".to_owned(),
            summary.browser.as_ref().map_or(Value::Null, |browser| {
                Value::Map(vec![
                    (
                        "engine".to_owned(),
                        Value::opt_str(browser.engine.as_deref()),
                    ),
                    (
                        "version".to_owned(),
                        Value::opt_str(browser.version.as_deref()),
                    ),
                ])
            }),
        ),
    ])
}

/// One capture manifest element as a JSON value.
fn capture_value(entry: &crate::summary::CaptureEntry) -> Value {
    Value::Map(vec![
        ("name".to_owned(), Value::str(entry.name.clone())),
        ("kind".to_owned(), Value::str(entry.kind.clone())),
        ("step".to_owned(), Value::str(entry.step.clone())),
        (
            "seq".to_owned(),
            entry.seq.map_or(Value::Null, |seq| Value::int(seq as i64)),
        ),
        ("rel".to_owned(), Value::opt_str(entry.rel.as_deref())),
        ("sha256".to_owned(), Value::opt_str(entry.sha256.as_deref())),
        ("bytes".to_owned(), Value::int(entry.bytes as i64)),
        (
            "inline".to_owned(),
            entry.inline.clone().unwrap_or(Value::Null),
        ),
        (
            "media_type".to_owned(),
            Value::opt_str(entry.media_type.as_deref()),
        ),
        ("secret".to_owned(), Value::Bool(entry.secret)),
    ])
}

/// The manifest elements as one JSON array, for a wire that frames it
/// itself.
pub fn captures_array(entries: &[crate::summary::CaptureEntry]) -> String {
    encode_value(&Value::List(entries.iter().map(capture_value).collect()))
}

/// `captures.ndjson`: one manifest element per line, each under the
/// schema version; empty when the run captured nothing.
pub(crate) fn captures_ndjson(entries: &[crate::summary::CaptureEntry]) -> Vec<u8> {
    let mut out = String::new();
    for entry in entries {
        out.push_str(&versioned(encode_value(&capture_value(entry))));
        out.push('\n');
    }
    out.into_bytes()
}
