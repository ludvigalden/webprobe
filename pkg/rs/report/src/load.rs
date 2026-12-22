//! Reading one captured run back: the run tree's record files as one
//! typed capture, for comparing runs without re-executing them. The
//! loader consumes exactly what the crate's own encoders write, so
//! there is no second record format.

use std::fmt;
use std::fs;
use std::path::Path;

use serde_json::Value as Json;

use crate::SCHEMA_VERSION;
use crate::outcome::Status;
use crate::record::Expected;

/// The largest record file read; a real record is a few MiB at most.
const RECORD_MAX_BYTES: u64 = 64 << 20;

/// Why a run tree could not be captured. Diff reports it as an invalid
/// operand, never a degraded comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadError {
    pub path: String,
    pub why: String,
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.why)
    }
}

impl std::error::Error for LoadError {}

/// One captured step record: the fields a comparison aligns and deltas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedStep {
    /// The step's number; `None` when a bound secret equals it and the
    /// record holds the redaction marker.
    pub seq: Option<u64>,
    /// The stable step address, such as `page:main/3.2`.
    pub path: String,
    pub node: String,
    pub label: Option<String>,
    pub status: Status,
    /// The named code, as spelled.
    pub code: Option<String>,
    pub observed: Option<String>,
    /// The digest of the step's saved capture file, when it saved one:
    /// two equal previews with different digests are a change.
    pub capture_sha256: Option<String>,
    /// The digest of a file the step made that is no capture: a
    /// screenshot, a download, a cookie jar.
    pub file_sha256: Option<String>,
    pub expected: Option<Expected>,
    /// The declared elisions, as printed.
    pub elisions: Vec<String>,
    pub duration_ms: Option<u64>,
}

/// The summary's check and step tallies. A verdict without a summary —
/// a refused document judged nothing — carries all zeroes. A tally a
/// bound secret equals is `None`: unknown, never a reconstructed figure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapturedCounts {
    pub sites: Option<i64>,
    pub executed: Option<i64>,
    pub ok: Option<i64>,
    pub fail: Option<i64>,
    pub warn: Option<i64>,
    pub error: Option<i64>,
    pub not_run: Option<i64>,
    pub steps: Option<i64>,
    pub captures: Option<i64>,
}

/// The summary's elision tallies, per class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapturedElisions {
    pub duration_waits: Option<i64>,
    pub duration_wait_ms: Option<i64>,
    pub optional_misses: Option<i64>,
    pub eval_uses: Option<i64>,
    pub init_scripts: Option<i64>,
    pub cells_skipped: Option<i64>,
    pub cells: Option<i64>,
}

/// One finished run's records, read back.
#[derive(Clone, Debug)]
pub struct Captured {
    pub runid: String,
    pub exit_code: u8,
    pub exit_name: String,
    /// The resolved browser class, when the record names one.
    pub class: Option<String>,
    pub steps: Vec<CapturedStep>,
    pub counts: CapturedCounts,
    pub elisions: CapturedElisions,
}

/// Capture one run tree. Both record files must be present, final and
/// agreeing: an interim `run.json`, an absent `result.json` or two
/// exits that disagree are all errors, so a half-written run is never
/// compared.
pub fn capture(dir: &Path) -> Result<Captured, LoadError> {
    let record = read_json(&dir.join("run.json"))?;
    let result = read_json(&dir.join("result.json"))?;
    require(&record, "run.json")?;
    require(&result, "result.json")?;
    let runid = string(&record, "run.json", "runid")?;
    let exit_code = code(&record, "run.json", "exit_code")?;
    let class = match record.get("class") {
        None | Some(Json::Null) => None,
        Some(Json::String(class)) => Some(class.clone()),
        Some(_) => {
            return Err(bad("run.json", "class is neither a string nor null"));
        }
    };
    let verdict = match result.get("verdict") {
        Some(verdict @ Json::Object(_)) => verdict,
        _ => return Err(bad("result.json", "the document names no verdict object")),
    };
    let verdict_exit = code(verdict, "result.json verdict", "exit_code")?;
    if verdict_exit != exit_code {
        return Err(bad(
            "result.json",
            format!("the verdict exits {verdict_exit}, but run.json records {exit_code}"),
        ));
    }
    let exit_name = string(verdict, "result.json verdict", "exit_name")?;
    let steps = steps(&result)?;
    let (counts, elisions) = match verdict.get("summary") {
        None | Some(Json::Null) => (CapturedCounts::zero(), CapturedElisions::zero()),
        Some(summary @ Json::Object(_)) => (tallies(summary)?, elision_tallies(summary)?),
        Some(_) => return Err(bad("result.json", "summary is neither an object nor null")),
    };
    Ok(Captured {
        runid,
        exit_code,
        exit_name,
        class,
        steps,
        counts,
        elisions,
    })
}

/// A record file's bytes as one JSON value, with the size cap applied
/// before anything is parsed.
fn read_json(path: &Path) -> Result<Json, LoadError> {
    let shown = path.display().to_string();
    let meta = fs::metadata(path).map_err(|error| LoadError {
        path: shown.clone(),
        why: error.to_string(),
    })?;
    if !meta.is_file() {
        return Err(LoadError {
            path: shown,
            why: "not a regular file".to_owned(),
        });
    }
    if meta.len() > RECORD_MAX_BYTES {
        return Err(LoadError {
            path: shown,
            why: format!("exceeds the {}-byte record cap", RECORD_MAX_BYTES),
        });
    }
    let bytes = fs::read(path).map_err(|error| LoadError {
        path: shown.clone(),
        why: error.to_string(),
    })?;
    serde_json::from_slice(&bytes).map_err(|error| LoadError {
        path: shown,
        why: format!("malformed JSON: {error}"),
    })
}

fn bad(where_: &str, why: impl Into<String>) -> LoadError {
    LoadError {
        path: where_.to_owned(),
        why: why.into(),
    }
}

fn require(value: &Json, where_: &str) -> Result<(), LoadError> {
    match value.get("schemaVersion") {
        Some(Json::Number(version)) if version.as_u64() == Some(u64::from(SCHEMA_VERSION)) => {
            Ok(())
        }
        _ => Err(bad(where_, format!("lacks schemaVersion {SCHEMA_VERSION}"))),
    }
}

fn string(value: &Json, where_: &str, key: &str) -> Result<String, LoadError> {
    value
        .get(key)
        .and_then(Json::as_str)
        .map(str::to_owned)
        .ok_or_else(|| bad(where_, format!("{key} is not a string")))
}

fn code(value: &Json, where_: &str, key: &str) -> Result<u8, LoadError> {
    value
        .get(key)
        .and_then(Json::as_u64)
        .and_then(|code| u8::try_from(code).ok())
        .ok_or_else(|| bad(where_, format!("{key} is not a final exit code")))
}

/// Whether `value` is the string marker a number is written as when a
/// bound secret equals it (`«secret:<name>»`): the figure is unknown.
fn is_marker(value: &Json) -> bool {
    value
        .as_str()
        .is_some_and(|text| text.starts_with("«secret:") && text.ends_with('»'))
}

/// The step records of the result document. A refusal-encoded step (a
/// vet refusal carries a source, never a seq) judged nothing and aligns
/// with nothing, so it is not a step here.
fn steps(result: &Json) -> Result<Vec<CapturedStep>, LoadError> {
    let where_ = "result.json";
    let events = result
        .get("events")
        .and_then(Json::as_array)
        .ok_or_else(|| bad(where_, "the document names no events array"))?;
    let mut out = Vec::new();
    for event in events {
        if event.get("type").and_then(Json::as_str) != Some("step") {
            continue;
        }
        if event.get("seq").is_none() {
            continue;
        }
        // A redacted seq is unknown: no figure is rebuilt from the
        // steps around it, which would be the secret itself.
        let seq = match event.get("seq") {
            Some(marker) if is_marker(marker) => None,
            other => Some(
                other
                    .and_then(Json::as_u64)
                    .ok_or_else(|| bad(where_, "a step's seq is not a number"))?,
            ),
        };
        let path = string(event, where_, "path")?;
        let status = event
            .get("status")
            .and_then(Json::as_str)
            .and_then(status_of)
            .ok_or_else(|| {
                bad(
                    where_,
                    format!("a step's status {path:?} is not in the set"),
                )
            })?;
        let expected = match event.get("expected") {
            None | Some(Json::Null) => None,
            Some(expected @ Json::Object(_)) => Some(Expected::new(
                opt(expected, "op").ok_or_else(|| bad(where_, "an expected operand has no op"))?,
                opt(expected, "value")
                    .ok_or_else(|| bad(where_, "an expected operand has no value"))?,
                opt(expected, "tol"),
            )),
            Some(_) => return Err(bad(where_, format!("{path}: expected is not an operand"))),
        };
        out.push(CapturedStep {
            seq,
            path,
            node: string(event, where_, "node").unwrap_or_default(),
            label: opt(event, "label"),
            status,
            code: opt(event, "code"),
            observed: opt(event, "observed"),
            file_sha256: event
                .get("artifacts")
                .and_then(Json::as_array)
                .and_then(|list| {
                    list.iter()
                        .find(|artifact| {
                            artifact.get("kind").and_then(Json::as_str) != Some("capture")
                        })
                        .and_then(|artifact| opt(artifact, "sha256"))
                }),
            capture_sha256: event
                .get("artifacts")
                .and_then(Json::as_array)
                .and_then(|list| {
                    list.iter()
                        .find(|artifact| {
                            artifact.get("kind").and_then(Json::as_str) == Some("capture")
                        })
                        .and_then(|artifact| opt(artifact, "sha256"))
                }),
            expected,
            elisions: match event.get("elisions") {
                None | Some(Json::Null) => Vec::new(),
                Some(Json::Array(list)) => {
                    let mut out = Vec::new();
                    for elision in list {
                        let Some(text) = elision.as_str() else {
                            return Err(bad(where_, "an elision is not a string"));
                        };
                        out.push(text.to_owned());
                    }
                    out
                }
                Some(_) => return Err(bad(where_, "elisions is not an array")),
            },
            duration_ms: event.get("duration_ms").and_then(Json::as_u64),
        });
    }
    Ok(out)
}

fn opt(value: &Json, key: &str) -> Option<String> {
    match value.get(key) {
        None | Some(Json::Null) => None,
        Some(Json::String(text)) => Some(text.clone()),
        Some(_) => None,
    }
}

fn status_of(word: &str) -> Option<Status> {
    Status::ALL
        .into_iter()
        .find(|status| status.spelling() == word)
}

fn whole(summary: &Json, key: &str) -> Result<Option<i64>, LoadError> {
    // A redacted tally is unknown.
    if summary.get(key).is_some_and(is_marker) {
        return Ok(None);
    }
    summary
        .get(key)
        .and_then(Json::as_i64)
        .map(Some)
        .ok_or_else(|| {
            bad(
                "result.json",
                format!("the summary's {key} is not a number"),
            )
        })
}

impl CapturedCounts {
    fn zero() -> Self {
        Self {
            sites: Some(0),
            executed: Some(0),
            ok: Some(0),
            fail: Some(0),
            warn: Some(0),
            error: Some(0),
            not_run: Some(0),
            steps: Some(0),
            captures: Some(0),
        }
    }
}

impl CapturedElisions {
    fn zero() -> Self {
        Self {
            duration_waits: Some(0),
            duration_wait_ms: Some(0),
            optional_misses: Some(0),
            eval_uses: Some(0),
            init_scripts: Some(0),
            cells_skipped: Some(0),
            cells: Some(0),
        }
    }
}

fn tallies(summary: &Json) -> Result<CapturedCounts, LoadError> {
    let checks = summary
        .get("counts")
        .and_then(|counts| counts.get("checks"))
        .ok_or_else(|| bad("result.json", "the summary names no check counts"))?;
    let counts = summary
        .get("counts")
        .ok_or_else(|| bad("result.json", "the summary names no counts"))?;
    Ok(CapturedCounts {
        sites: whole(checks, "sites")?,
        executed: whole(checks, "executed")?,
        ok: whole(checks, "ok")?,
        fail: whole(checks, "fail")?,
        warn: whole(checks, "warn")?,
        error: whole(checks, "error")?,
        not_run: whole(checks, "not_run")?,
        steps: whole(counts, "steps")?,
        captures: whole(counts, "captures")?,
    })
}

fn elision_tallies(summary: &Json) -> Result<CapturedElisions, LoadError> {
    let elisions = summary
        .get("elisions")
        .ok_or_else(|| bad("result.json", "the summary names no elisions"))?;
    Ok(CapturedElisions {
        duration_waits: whole(elisions, "duration_waits")?,
        duration_wait_ms: whole(elisions, "duration_wait_ms")?,
        optional_misses: whole(elisions, "optional_misses")?,
        eval_uses: whole(elisions, "eval_uses")?,
        init_scripts: whole(elisions, "init_scripts")?,
        cells_skipped: whole(elisions, "cells_skipped")?,
        cells: whole(elisions, "cells")?,
    })
}
