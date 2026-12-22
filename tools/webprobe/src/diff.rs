//! `webprobe diff <run-a> <run-b>`: compare two captured runs' step
//! results, read-only, over the run-artifact records alone. Steps align
//! by path; a run that cannot be read is invalid, never a degraded
//! comparison.

use std::collections::BTreeMap;
use std::path::PathBuf;

use clap::Args;
use webprobe_report::{Captured, CapturedStep, Exit, Format, Value, VerdictRecord, capture};

use crate::Failure;
use crate::interrupt::Shared;
use crate::prune;

#[derive(Args)]
pub(crate) struct DiffArgs {
    /// The first run: a run id under the runs root, or a run directory
    run_a: String,
    /// The second run: a run id under the runs root, or a run directory
    run_b: String,
    /// The output encoding
    #[arg(long, value_parser = crate::format_of, default_value = Format::DEFAULT.spelling())]
    format: Format,
}

pub(crate) fn diff(args: DiffArgs, shared: &Shared) -> Exit {
    let emitter = prune::terminal(args.format);
    let outcome = compared(&args.run_a, &args.run_b).map(|verdict| crate::Vetted {
        events: Vec::new(),
        verdict: verdict.with_field("verb", Value::str("diff")),
    });
    prune::finish(emitter, outcome, shared)
}

/// One comparison: resolve both operands, capture both runs, judge.
fn compared(run_a: &str, run_b: &str) -> Result<VerdictRecord, Failure> {
    let a = resolve(run_a).map_err(Failure::invalid)?;
    let b = resolve(run_b).map_err(Failure::invalid)?;
    let a = capture(&a).map_err(|error| Failure::invalid(error.to_string()))?;
    let b = capture(&b).map_err(|error| Failure::invalid(error.to_string()))?;
    Ok(report(&a, &b))
}

/// An operand's run tree: a canonical run id names its directory under
/// the runs root, anything else is a directory path. Whatever it names
/// must be a directory, or the artifact is absent.
fn resolve(operand: &str) -> Result<PathBuf, String> {
    let path = if prune::ulid_name(operand).is_some() {
        crate::input::runs_root()
            .map_err(|failure| failure.message)?
            .join(operand)
    } else {
        PathBuf::from(operand)
    };
    match std::fs::metadata(&path) {
        Ok(meta) if meta.is_dir() => Ok(path),
        Ok(_) => Err(format!("diff: {} is not a run directory", path.display())),
        Err(error) => Err(format!("diff: {}: {error}", path.display())),
    }
}

/// One row of the alignment: both sides hold the path, or only one.
enum Row<'a> {
    Both {
        left: &'a CapturedStep,
        right: &'a CapturedStep,
    },
    Only {
        step: &'a CapturedStep,
        /// In the first run only; `false` names an extra in the second.
        missing: bool,
    },
}

fn path_of<'a>(row: &Row<'a>) -> &'a str {
    match row {
        Row::Both { left, .. } => &left.path,
        Row::Only { step, .. } => &step.path,
    }
}

/// The verdict: one table line per aligned step, missing and extra
/// steps, operand deltas on checks, and the run-level count and elision
/// deltas. Differences decide fail; an equal pair decides pass.
fn report(a: &Captured, b: &Captured) -> VerdictRecord {
    let mut lines = Vec::new();
    let mut step_values = Vec::new();
    let mut differences = 0usize;
    let mut aligned = 0usize;

    if a.exit_code != b.exit_code {
        differences += 1;
        lines.push(format!(
            "exit {} {} → {} {}",
            a.exit_code, a.exit_name, b.exit_code, b.exit_name
        ));
    }
    if a.class != b.class {
        differences += 1;
        lines.push(format!(
            "class {} → {}",
            a.class.as_deref().unwrap_or("-"),
            b.class.as_deref().unwrap_or("-")
        ));
    }

    // Every path once, occurrences of a repeated path paired in recorded
    // order, the leftovers missing or extra. Paths are walked in chosen
    // (sorted) order, so the table is independent of arrival order.
    let mut left: BTreeMap<&str, Vec<&CapturedStep>> = BTreeMap::new();
    for step in &a.steps {
        left.entry(step.path.as_str()).or_default().push(step);
    }
    let mut right: BTreeMap<&str, Vec<&CapturedStep>> = BTreeMap::new();
    for step in &b.steps {
        right.entry(step.path.as_str()).or_default().push(step);
    }
    let mut rows: Vec<Row<'_>> = Vec::new();
    for (path, lefts) in &left {
        match right.remove(path) {
            Some(rights) => {
                for (left, right) in lefts.iter().zip(rights.iter()) {
                    rows.push(Row::Both { left, right });
                    aligned += 1;
                }
                for step in lefts.iter().skip(rights.len()) {
                    rows.push(Row::Only {
                        step,
                        missing: true,
                    });
                }
                for step in rights.iter().skip(lefts.len()) {
                    rows.push(Row::Only {
                        step,
                        missing: false,
                    });
                }
            }
            None => {
                for step in lefts {
                    rows.push(Row::Only {
                        step,
                        missing: true,
                    });
                }
            }
        }
    }
    for rights in right.values() {
        for step in rights {
            rows.push(Row::Only {
                step,
                missing: false,
            });
        }
    }
    rows.sort_by(|x, y| path_of(x).cmp(path_of(y)));

    for row in &rows {
        if let Row::Only { step, missing } = row {
            differences += 1;
            let (relation, note) = if *missing {
                ("missing", "only in the first run")
            } else {
                ("extra", "only in the second run")
            };
            lines.push(format!("{relation} {} {} ({note})", step.path, step.status));
            step_values.push(Value::Map(vec![
                ("path".to_owned(), Value::str(&step.path)),
                ("relation".to_owned(), Value::str(relation)),
                (
                    if *missing { "a" } else { "b" }.to_owned(),
                    step_value(step),
                ),
            ]));
            continue;
        }
        let Row::Both { left, right } = row else {
            unreachable!("the row is one of the two shapes")
        };
        let changed = left.status != right.status;
        let mut deltas = Vec::new();
        let (seen, seen_then) = (own_place(&left.observed, a), own_place(&right.observed, b));
        if seen != seen_then && !timing_derived(&seen, &seen_then) {
            // A passing check records nothing it saw: a dash
            // would read as nothing there.
            deltas.push(format!(
                "observed {} → {}",
                left.observed.as_deref().unwrap_or("(not recorded)"),
                right.observed.as_deref().unwrap_or("(not recorded)")
            ));
        }
        if left.capture_sha256 != right.capture_sha256 {
            deltas.push(format!(
                "capture sha256 {} → {}",
                left.capture_sha256.as_deref().unwrap_or("-"),
                right.capture_sha256.as_deref().unwrap_or("-")
            ));
        }
        if left.file_sha256 != right.file_sha256 {
            deltas.push(format!(
                "file sha256 {} → {}",
                left.file_sha256.as_deref().unwrap_or("-"),
                right.file_sha256.as_deref().unwrap_or("-")
            ));
        }
        if left.expected != right.expected {
            deltas.push(format!(
                "expected {} → {}",
                expected_of(left),
                expected_of(right)
            ));
        }
        if left.code != right.code {
            deltas.push(format!(
                "code {} → {}",
                left.code.as_deref().unwrap_or("-"),
                right.code.as_deref().unwrap_or("-")
            ));
        }
        if left.elisions != right.elisions {
            deltas.push(format!(
                "elisions {} → {}",
                list_of(&left.elisions),
                list_of(&right.elisions)
            ));
        }
        if changed || !deltas.is_empty() {
            differences += 1;
        }
        if changed {
            lines.push(format!(
                "change {} {} → {}",
                left.path, left.status, right.status
            ));
        } else {
            lines.push(format!("same   {} {}", left.path, left.status));
        }
        for delta in &deltas {
            lines.push(format!("delta  {} {delta}", left.path));
        }
        step_values.push(Value::Map(vec![
            ("path".to_owned(), Value::str(&left.path)),
            (
                "relation".to_owned(),
                Value::str(if changed { "changed" } else { "same" }),
            ),
            ("a".to_owned(), step_value(left)),
            ("b".to_owned(), step_value(right)),
            (
                "deltas".to_owned(),
                Value::List(deltas.iter().map(Value::str).collect()),
            ),
        ]));
    }

    let count_deltas = deltas_of(&[
        ("sites", a.counts.sites, b.counts.sites),
        ("executed", a.counts.executed, b.counts.executed),
        ("ok", a.counts.ok, b.counts.ok),
        ("fail", a.counts.fail, b.counts.fail),
        ("warn", a.counts.warn, b.counts.warn),
        ("error", a.counts.error, b.counts.error),
        ("not_run", a.counts.not_run, b.counts.not_run),
        ("steps", a.counts.steps, b.counts.steps),
        ("captures", a.counts.captures, b.counts.captures),
    ]);
    if !count_deltas.is_empty() {
        lines.push(format!("counts {}", count_deltas.join(", ")));
    }
    let elision_deltas = deltas_of(&[
        (
            "duration-waits",
            a.elisions.duration_waits,
            b.elisions.duration_waits,
        ),
        (
            "duration-wait-ms",
            a.elisions.duration_wait_ms,
            b.elisions.duration_wait_ms,
        ),
        (
            "optional-misses",
            a.elisions.optional_misses,
            b.elisions.optional_misses,
        ),
        ("eval-uses", a.elisions.eval_uses, b.elisions.eval_uses),
        (
            "init-scripts",
            a.elisions.init_scripts,
            b.elisions.init_scripts,
        ),
        (
            "cells-skipped",
            a.elisions.cells_skipped,
            b.elisions.cells_skipped,
        ),
        ("cells", a.elisions.cells, b.elisions.cells),
    ]);
    if !elision_deltas.is_empty() {
        lines.push(format!("elisions {}", elision_deltas.join(", ")));
    }
    differences += count_deltas.len() + elision_deltas.len();

    let exit = if differences == 0 {
        Exit::Pass
    } else {
        Exit::Fail
    };
    let reason = if differences == 0 {
        format!(
            "no differences: {} steps aligned across {} and {}",
            aligned, a.runid, b.runid
        )
    } else {
        format!("{differences} difference(s): {} and {}", a.runid, b.runid)
    };
    let run_value = |captured: &Captured| {
        Value::Map(vec![
            ("runid".to_owned(), Value::str(&captured.runid)),
            (
                "exit_code".to_owned(),
                Value::int(i64::from(captured.exit_code)),
            ),
            ("exit_name".to_owned(), Value::str(&captured.exit_name)),
            (
                "class".to_owned(),
                Value::opt_str(captured.class.as_deref()),
            ),
        ])
    };
    let mut record = VerdictRecord::new(exit)
        .with_reason(reason)
        .with_field("run_a", run_value(a))
        .with_field("run_b", run_value(b))
        .with_field("steps", Value::List(step_values))
        .with_field("differences", Value::int(differences as i64))
        .with_field("aligned", Value::int(aligned as i64))
        .with_field("counts_a", counts_value(a))
        .with_field("counts_b", counts_value(b))
        .with_field("elisions_a", elisions_value(a))
        .with_field("elisions_b", elisions_value(b))
        .with_field(
            "count_deltas",
            Value::List(count_deltas.iter().map(Value::str).collect()),
        )
        .with_field(
            "elision_deltas",
            Value::List(elision_deltas.iter().map(Value::str).collect()),
        );
    for line in lines {
        record = record.with_line(line);
    }
    record
}

/// The differing entries of a tally table, `name old → new`.
/// The tallies that differ. A tally redacted in either run is unknown,
/// and an unknown tally is no delta.
fn deltas_of(entries: &[(&str, Option<i64>, Option<i64>)]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|&(name, left, right)| match (left, right) {
            (Some(left), Some(right)) if left != right => Some(format!("{name} {left} → {right}")),
            _ => None,
        })
        .collect()
}

/// An observed text with the run's own directory left out: where a run
/// keeps its files says nothing about what it saw.
fn own_place(observed: &Option<String>, run: &Captured) -> Option<String> {
    observed
        .as_ref()
        .map(|text| text.replace(&run.runid, "<run>"))
}

/// A pair of observed strings that differs only in a trailing
/// `after N ms` measured wait duration: timing jitter, not content —
/// two replays of one document measure different durations for the
/// same outcome, so the pair compares equal.
fn timing_derived(a: &Option<String>, b: &Option<String>) -> bool {
    match (a.as_deref(), b.as_deref()) {
        (Some(a), Some(b)) => a != b && strip_measured(a) == strip_measured(b),
        _ => false,
    }
}

/// The text before a trailing `after N ms` measured-duration segment.
fn strip_measured(text: &str) -> &str {
    let Some(at) = text.rfind(" after ") else {
        return text;
    };
    match text[at + " after ".len()..].strip_suffix(" ms") {
        Some(digits) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
            &text[..at]
        }
        _ => text,
    }
}

fn list_of(elisions: &[String]) -> String {
    let joined = elisions.join(";");
    if joined.is_empty() {
        "-".to_owned()
    } else {
        joined
    }
}

fn expected_of(step: &CapturedStep) -> String {
    step.expected.as_ref().map_or_else(
        || "-".to_owned(),
        |expected| {
            let mut shown = format!("{} {}", expected.op, expected.value);
            if let Some(tol) = &expected.tol {
                shown.push_str(&format!(" {tol}"));
            }
            shown
        },
    )
}

fn step_value(step: &CapturedStep) -> Value {
    let expected = step.expected.as_ref().map_or(Value::Null, |expected| {
        Value::Map(vec![
            ("op".to_owned(), Value::str(&expected.op)),
            ("value".to_owned(), Value::str(&expected.value)),
            ("tol".to_owned(), Value::opt_str(expected.tol.as_deref())),
        ])
    });
    Value::Map(vec![
        (
            "seq".to_owned(),
            step.seq.map_or(Value::Null, |seq| Value::int(seq as i64)),
        ),
        ("status".to_owned(), Value::str(step.status.spelling())),
        ("code".to_owned(), Value::opt_str(step.code.as_deref())),
        (
            "observed".to_owned(),
            Value::opt_str(step.observed.as_deref()),
        ),
        ("expected".to_owned(), expected),
        (
            "elisions".to_owned(),
            Value::List(step.elisions.iter().map(Value::str).collect()),
        ),
    ])
}

/// A tally as a JSON number, `null` when it is redacted.
fn opt(tally: Option<i64>) -> Value {
    tally.map_or(Value::Null, Value::int)
}

fn counts_value(captured: &Captured) -> Value {
    Value::Map(vec![
        ("sites".to_owned(), opt(captured.counts.sites)),
        ("executed".to_owned(), opt(captured.counts.executed)),
        ("ok".to_owned(), opt(captured.counts.ok)),
        ("fail".to_owned(), opt(captured.counts.fail)),
        ("warn".to_owned(), opt(captured.counts.warn)),
        ("error".to_owned(), opt(captured.counts.error)),
        ("not_run".to_owned(), opt(captured.counts.not_run)),
        ("steps".to_owned(), opt(captured.counts.steps)),
        ("captures".to_owned(), opt(captured.counts.captures)),
    ])
}

fn elisions_value(captured: &Captured) -> Value {
    Value::Map(vec![
        (
            "duration_waits".to_owned(),
            opt(captured.elisions.duration_waits),
        ),
        (
            "duration_wait_ms".to_owned(),
            opt(captured.elisions.duration_wait_ms),
        ),
        (
            "optional_misses".to_owned(),
            opt(captured.elisions.optional_misses),
        ),
        ("eval_uses".to_owned(), opt(captured.elisions.eval_uses)),
        (
            "init_scripts".to_owned(),
            opt(captured.elisions.init_scripts),
        ),
        (
            "cells_skipped".to_owned(),
            opt(captured.elisions.cells_skipped),
        ),
        ("cells".to_owned(), opt(captured.elisions.cells)),
    ])
}
