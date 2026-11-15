//! `records`: one `webprobe run --format ndjson` stream in, relmap's
//! case records out. The verdict record decides the case; the step
//! records become its subcases. A stream this cannot read as one run is
//! refused, never guessed at.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Map, Value};
use webprobe_report::{Exit, SCHEMA_VERSION, TABLE};

use crate::{Failure, NAME};

/// The stream was refused: no record is written.
pub(crate) const REFUSED: u8 = 2;

/// The case record relmap reads: the document's verdict.
#[derive(Serialize)]
struct Case<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    id: &'a str,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checks: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    evidence: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sub: Vec<Sub>,
}

/// One step of the document, as a subcase.
#[derive(Serialize)]
struct Sub {
    name: String,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

/// The record that closes the output: one document was dispatched, and
/// `terminal` says whether it reached a verdict.
#[derive(Serialize)]
struct End {
    #[serde(rename = "type")]
    kind: &'static str,
    dispatched: u8,
    terminal: u8,
}

fn refused(message: impl Into<String>) -> Failure {
    Failure::new(REFUSED, message)
}

/// A field's text, when it is a string that says something.
fn text(record: &Map<String, Value>, name: &str) -> Option<String> {
    record
        .get(name)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

/// The records for one stream: the case, when the run reached a
/// verdict that judges it, then `end`. `exit` is the process's own
/// exit status, when the caller knows it.
pub(crate) fn records(case: &str, exit: Option<u8>, stream: &[u8]) -> Result<Vec<u8>, Failure> {
    let stream = std::str::from_utf8(stream)
        .map_err(|error| refused(format!("the stream is not UTF-8: {error}")))?;
    let mut verdict = None;
    let mut subs = Vec::new();
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    for (index, line) in stream.lines().enumerate() {
        let number = index + 1;
        if line.trim().is_empty() {
            continue;
        }
        let record: Value = serde_json::from_str(line)
            .map_err(|error| refused(format!("line {number} is not JSON: {error}")))?;
        let Value::Object(record) = record else {
            return Err(refused(format!("line {number} is not a JSON object")));
        };
        // A stream of another schema may spell a verdict differently.
        if let Some(version) = record.get("schemaVersion")
            && version.as_u64() != Some(u64::from(SCHEMA_VERSION))
        {
            return Err(refused(format!(
                "line {number} has schemaVersion {version}; this adapter reads {SCHEMA_VERSION}"
            )));
        }
        let Some(kind) = record.get("type").and_then(Value::as_str) else {
            return Err(refused(format!("line {number} names no record type")));
        };
        match kind {
            "verdict" if verdict.is_some() => {
                return Err(refused(format!("line {number} is a second verdict")));
            }
            "verdict" => verdict = Some(record),
            "step" if verdict.is_some() => {
                return Err(refused(format!(
                    "line {number} is a step after the verdict"
                )));
            }
            "step" => {
                let mut sub = sub(&record, number)?;
                // A guard can fire, and a refusal can land, twice at
                // one place; later ones are numbered so each subcase
                // keeps a name of its own.
                let count = seen.entry(sub.name.clone()).or_insert(0);
                *count += 1;
                if *count > 1 {
                    sub.name = format!("{}#{count}", sub.name);
                }
                subs.push(sub);
            }
            // Notes and progress judge nothing.
            _ => {}
        }
    }
    let mut out = Vec::new();
    // An interrupted run prints no verdict, and a stream cut short has
    // none either: the document reached no judgement to report, and
    // saying so here tells a reader why the case has no record.
    let judgement = match verdict {
        Some(verdict) => judged(case, exit, &verdict, subs)?,
        None => None,
    };
    let terminal = match judgement {
        Some(case) => {
            write_line(&mut out, &case)?;
            1
        }
        None => {
            eprintln!("{NAME}: the run reached no verdict that judges {case}; no case record");
            0
        }
    };
    write_line(
        &mut out,
        &End {
            kind: "end",
            dispatched: 1,
            terminal,
        },
    )?;
    Ok(out)
}

fn write_line(out: &mut Vec<u8>, record: &impl Serialize) -> Result<(), Failure> {
    serde_json::to_writer(&mut *out, record)
        .map_err(|error| refused(format!("a record could not be encoded: {error}")))?;
    out.push(b'\n');
    Ok(())
}

/// A step record as a subcase. A refusal has no path; its place in the
/// source names it.
fn sub(record: &Map<String, Value>, number: usize) -> Result<Sub, Failure> {
    let Some(word) = record.get("status").and_then(Value::as_str) else {
        return Err(refused(format!("line {number} is a step without a status")));
    };
    let code = text(record, "code");
    let (status, reason) = match word {
        "ok" => ("passed", None),
        // A warn never fails its run, so the subcase passes and says
        // what it absorbed.
        "warn" => ("passed", Some(code.unwrap_or_else(|| "warn".to_owned()))),
        "FAIL" => ("failed", code),
        "error" => ("errored", code),
        "not-run" => ("not-run", text(record, "not_run")),
        other => {
            return Err(refused(format!(
                "line {number} has the unknown step status {other:?}"
            )));
        }
    };
    let name = text(record, "path").unwrap_or_else(|| {
        let place = |name: &str| record.get(name).and_then(Value::as_u64);
        match (text(record, "source"), place("line"), place("column")) {
            (Some(source), Some(line), Some(column)) => format!("{source}:{line}:{column}"),
            _ => "step".to_owned(),
        }
    });
    Ok(Sub {
        name,
        status,
        reason,
    })
}

/// The case a verdict judges, or `None` for an interrupted run, which
/// judged nothing.
fn judged<'a>(
    case: &'a str,
    exit: Option<u8>,
    verdict: &Map<String, Value>,
    sub: Vec<Sub>,
) -> Result<Option<Case<'a>>, Failure> {
    let Some(code) = verdict.get("exit_code").and_then(Value::as_u64) else {
        return Err(refused("the verdict names no exit_code"));
    };
    if let Some(exit) = exit
        && u64::from(exit) != code
    {
        return Err(refused(format!(
            "the verdict names exit {code}, but the run exited {exit}"
        )));
    }
    let Some(row) = TABLE.iter().find(|row| u64::from(row.code()) == code) else {
        return Err(refused(format!(
            "the verdict's exit {code} is not in webprobe's exit table"
        )));
    };
    let (status, reason) = match row.exit() {
        Exit::Pass => ("passed", None),
        Exit::Fail => ("failed", None),
        // The infra code says which part failed: a missing browser and
        // a lease timeout call for different remedies.
        Exit::Infra => (
            "errored",
            Some(text(verdict, "code").unwrap_or_else(|| row.name().to_owned())),
        ),
        Exit::Invalid | Exit::Error | Exit::Vacuous | Exit::Usage => {
            ("errored", Some(row.name().to_owned()))
        }
        Exit::Sigint | Exit::Sigterm => return Ok(None),
        _ => {
            return Err(refused(format!(
                "the verdict's exit {code} ({}) has no case status",
                row.name()
            )));
        }
    };
    let summary = verdict.get("summary");
    let number = |pointer: &str| summary?.pointer(pointer)?.as_u64();
    let checks = number("/counts/checks/executed");
    if status == "passed" {
        // A pass is only reported with what makes it one: an executed
        // check, and no step that contradicts it.
        if checks.unwrap_or(0) == 0 {
            return Err(refused("the verdict passes but counts no executed check"));
        }
        if let Some(sub) = sub
            .iter()
            .find(|sub| matches!(sub.status, "failed" | "errored"))
        {
            return Err(refused(format!(
                "the verdict passes but step {} is {}",
                sub.name, sub.status
            )));
        }
    }
    let evidence = summary
        .and_then(|summary| summary.get("artifact_dir"))
        .and_then(Value::as_str)
        .filter(|dir| !dir.is_empty())
        .map(str::to_owned);
    Ok(Some(Case {
        kind: "case",
        id: case,
        status,
        reason,
        duration_ms: number("/duration_ms"),
        checks,
        // A pass has nothing to explain; any other verdict's reason
        // says which condition decided it.
        detail: text(verdict, "reason").filter(|_| status != "passed"),
        evidence: evidence.into_iter().collect(),
        sub,
    }))
}
