//! The levels set: each outcome script is replayed at every format and
//! level. The exit must not move, each level's event kinds must match
//! the level table, and `show=` must change only the text capture line.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::manifest::Case;
use crate::run;

const FORMATS: [&str; 4] = ["text", "ndjson", "json", "agent"];
const LEVELS: [&str; 4] = ["quiet", "steps", "trace", "debug"];

/// The level table, transcribed by hand from the design: the grades
/// each level adds to the one below it. A level writes its own row and
/// every row above it.
const TABLE: [(&str, &[&str]); 4] = [
    ("quiet", &["verdict", "step-failing"]),
    (
        "steps",
        &["step-reporting", "flow", "queue", "lease", "class"],
    ),
    ("trace", &["step-other", "net", "locator"]),
    ("debug", &["console", "cdp", "driver"]),
];

/// The grades a levels script must exercise between them, so the
/// census cannot pass on a script that shows nothing.
const GRADES: [&str; 12] = [
    "step-failing",
    "step-reporting",
    "step-other",
    "flow",
    "queue",
    "lease",
    "class",
    "net",
    "locator",
    "console",
    "cdp",
    "driver",
];

/// Kinds that the json document never carries: they are live only.
const LIVE_ONLY: [&str; 2] = ["queue", "lease"];

fn admits(level: &str, grade: &str) -> bool {
    let Some(at) = TABLE.iter().position(|(name, _)| *name == level) else {
        return false;
    };
    TABLE[..=at]
        .iter()
        .any(|(_, grades)| grades.contains(&grade))
}

/// One expected event: its kind on the stream and its grade, read from
/// the script without the product's help.
#[derive(Clone)]
struct Expected {
    kind: String,
    grade: String,
    /// For capture steps: the capture name, value and `show=`.
    capture: Option<(String, String, String)>,
}

/// The script's events in written order, graded by the table's rules:
/// FAIL and error steps are failing; warn, check, capture, elided and
/// `report=yes` steps are reporting; every other step is other.
fn expected(script: &str) -> Result<Vec<Expected>, String> {
    let mut out: Vec<Expected> = Vec::new();
    for line in script.lines() {
        let fields: Vec<&str> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        match fields.as_slice() {
            ["note", kind, ..] | ["progress", kind, ..] => out.push(Expected {
                kind: (*kind).to_owned(),
                grade: (*kind).to_owned(),
                capture: None,
            }),
            ["step", status, check, rest @ ..] => {
                let option = |key: &str| {
                    rest.iter()
                        .find_map(|field| field.strip_prefix(&format!("{key}=")[..]))
                };
                let grade = if matches!(*status, "FAIL" | "error") {
                    "step-failing"
                } else if *status == "warn"
                    || *check != "-"
                    || option("as").is_some()
                    || option("report") == Some("yes")
                {
                    "step-reporting"
                } else {
                    "step-other"
                };
                let capture = option("as").map(|name| {
                    (
                        name.to_owned(),
                        option("value").unwrap_or("").to_owned(),
                        option("show").unwrap_or("value").to_owned(),
                    )
                });
                out.push(Expected {
                    kind: "step".to_owned(),
                    grade: grade.to_owned(),
                    capture,
                });
            }
            ["elision", ..] => {
                let last = out
                    .last_mut()
                    .filter(|event| event.kind == "step")
                    .ok_or("an elision line must follow a step")?;
                if last.grade == "step-other" {
                    last.grade = "step-reporting".to_owned();
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Replay one levels script at every format and level, and check it.
pub(crate) fn one(
    replay: &Path,
    script: &Path,
    case: &Case,
    scratch: &Path,
) -> Result<String, String> {
    let text =
        fs::read_to_string(script).map_err(|error| format!("{}: {error}", script.display()))?;
    let events = expected(&text)?;
    let progress = progress_lines(&text)?;
    let queued = queued_line(&text)?;
    let mut problems = Vec::new();
    let mut census = Vec::new();
    for level in LEVELS {
        let admitted: Vec<&Expected> = events.iter().filter(|e| admits(level, &e.grade)).collect();
        let mut per_format: BTreeMap<&str, (String, String)> = BTreeMap::new();
        for format in FORMATS {
            let at = scratch.join(format!("{format}-{level}"));
            let (exit, stdout, stderr) = replay_at(replay, script, format, level, &at)?;
            if exit != Some(case.exit) {
                problems.push(format!(
                    "{format}/{level}: exit {} (expected {})",
                    exit.map_or("signal".to_owned(), |code| code.to_string()),
                    case.exit
                ));
            }
            per_format.insert(format, (stdout, stderr));
        }
        let (ndjson, ndjson_err) = &per_format["ndjson"];
        if !ndjson_err.is_empty() {
            problems.push(format!("ndjson/{level}: stderr is not empty"));
        }
        match kinds_ndjson(ndjson) {
            Ok(kinds) => {
                let mut want: Vec<String> = admitted.iter().map(|e| e.kind.clone()).collect();
                want.push("verdict".to_owned());
                if kinds != want {
                    problems.push(format!(
                        "ndjson/{level}: kinds [{}] (the table gives [{}])",
                        kinds.join(","),
                        want.join(",")
                    ));
                }
                census.push(format!("{level}={}", tally(&kinds)));
            }
            Err(why) => problems.push(format!("ndjson/{level}: {why}")),
        }
        let (json, _) = &per_format["json"];
        match kinds_json(json) {
            Ok(kinds) => {
                let mut want: Vec<String> = admitted
                    .iter()
                    .filter(|e| !LIVE_ONLY.contains(&e.kind.as_str()))
                    .map(|e| e.kind.clone())
                    .collect();
                want.push("verdict".to_owned());
                if kinds != want {
                    problems.push(format!(
                        "json/{level}: kinds [{}] (the table gives [{}])",
                        kinds.join(","),
                        want.join(",")
                    ));
                }
            }
            Err(why) => problems.push(format!("json/{level}: {why}")),
        }
        let (text_out, text_err) = &per_format["text"];
        text_streams(level, &admitted, text_out, text_err, ndjson, &mut problems);
        progress_payloads(level, &progress, ndjson, text_err, &mut problems);
        queue_summary(level, queued.as_ref(), json, &mut problems);
        let (agent_out, agent_err) = &per_format["agent"];
        agent_streams(
            level,
            case,
            &admitted,
            agent_out,
            agent_err,
            queued.as_ref(),
            &mut problems,
        );
    }
    for grade in GRADES {
        if !events.iter().any(|e| e.grade == grade) {
            problems.push(format!(
                "the script shows no {grade} event; the census would be vacuous"
            ));
        }
    }
    if problems.is_empty() {
        Ok(format!(
            "  exit {} at 16 combinations; {}",
            case.exit,
            census.join(" ")
        ))
    } else {
        Err(problems.join("; "))
    }
}

/// The text streams: queue and lease lines on stderr only, one stdout
/// line per other admitted event before the verdict, and capture lines
/// shaped by `show=` while the ndjson record keeps the value.
fn text_streams(
    level: &str,
    admitted: &[&Expected],
    stdout: &str,
    stderr: &str,
    ndjson: &str,
    problems: &mut Vec<String>,
) {
    let live = admitted
        .iter()
        .filter(|e| LIVE_ONLY.contains(&e.kind.as_str()))
        .count();
    let err_lines: Vec<&str> = stderr.lines().collect();
    if err_lines.len() != live
        || !err_lines
            .iter()
            .all(|line| line.starts_with("queue ") || line.starts_with("lease "))
    {
        problems.push(format!(
            "text/{level}: stderr has {} lines, expected {live} queue and lease lines",
            err_lines.len()
        ));
    }
    let before: Vec<&str> = stdout
        .lines()
        .take_while(|line| !line.starts_with("verdict: "))
        .collect();
    let rest = admitted.len() - live;
    if before.len() != rest {
        problems.push(format!(
            "text/{level}: {} stdout lines before the verdict, expected {rest}",
            before.len()
        ));
    }
    if before
        .iter()
        .any(|line| line.starts_with("queue ") || line.starts_with("lease "))
    {
        problems.push(format!("text/{level}: a queue or lease line is on stdout"));
    }
    if !stdout
        .lines()
        .any(|line| line.starts_with("verdict: exit "))
    {
        problems.push(format!("text/{level}: no verdict line"));
    }
    for event in admitted {
        let Some((name, value, show)) = &event.capture else {
            continue;
        };
        let line = before
            .iter()
            .find(|line| line.starts_with('·') && line.split_whitespace().nth(2) == Some(name));
        let Some(line) = line else {
            problems.push(format!("text/{level}: no capture line for {name}"));
            continue;
        };
        let want = match show.as_str() {
            "none" => String::new(),
            "json" => format!(" = \"{value}\""),
            _ => format!(" = {value}"),
        };
        if !line.ends_with(&format!("{name}{want}")) {
            problems.push(format!(
                "text/{level}: capture line {line:?} does not show {name} as show={show}"
            ));
        }
        let carried = ndjson.lines().any(|record| {
            record.contains(&format!("\"as\":\"{name}\""))
                && record.contains(&format!("\"observed\":\"{value}\""))
                && record.contains(&format!("\"show\":\"{show}\""))
        });
        if !carried {
            problems.push(format!(
                "ndjson/{level}: the {name} record does not carry its value and show={show}"
            ));
        }
    }
}

/// The agent streams: stdout is only step lines and one final summary
/// object; every other admitted event is a stderr line. The object
/// carries the exit, the declared queue time and one failing entry per
/// admitted FAIL or error step.
fn agent_streams(
    level: &str,
    case: &Case,
    admitted: &[&Expected],
    stdout: &str,
    stderr: &str,
    queued: Option<&(u64, String)>,
    problems: &mut Vec<String>,
) {
    let steps = admitted
        .iter()
        .filter(|e| e.kind == "step")
        .collect::<Vec<_>>();
    let failing = admitted
        .iter()
        .filter(|e| e.kind == "step" && e.grade == "step-failing")
        .count();
    let mut lines = stdout.lines().rev();
    let Some(object) = lines.next() else {
        problems.push(format!("agent/{level}: stdout is empty"));
        return;
    };
    let document: serde_json::Value = match serde_json::from_str(object) {
        Ok(document) => document,
        Err(error) => {
            problems.push(format!("agent/{level}: the last line is not JSON: {error}"));
            return;
        }
    };
    if document["schemaVersion"] != serde_json::json!(1) {
        problems.push(format!(
            "agent/{level}: the object carries no schema version"
        ));
    }
    if document["code"].as_i64() != Some(i64::from(case.exit)) {
        problems.push(format!(
            "agent/{level}: code {} (expected {})",
            document["code"], case.exit
        ));
    }
    let want_failing = serde_json::json!(failing);
    if document["failing"].as_array().map(Vec::len) != Some(failing) {
        problems.push(format!(
            "agent/{level}: failing {} (the script admits {want_failing})",
            document["failing"]
        ));
    }
    let want_queued = serde_json::json!(queued.map_or(0, |(ms, _)| *ms));
    if document["durations"]["queued_ms"] != want_queued {
        problems.push(format!(
            "agent/{level}: durations.queued_ms {} (the script gives {want_queued})",
            document["durations"]["queued_ms"]
        ));
    }
    let before: Vec<&str> = lines.collect::<Vec<_>>().into_iter().rev().collect();
    if before.len() != steps.len() {
        problems.push(format!(
            "agent/{level}: {} stdout lines before the object, expected {}",
            before.len(),
            steps.len()
        ));
    }
    if before
        .iter()
        .any(|line| line.starts_with("queue ") || line.starts_with("lease "))
    {
        problems.push(format!("agent/{level}: a queue or lease line is on stdout"));
    }
    let err_lines: Vec<&str> = stderr.lines().collect();
    let other = admitted.len() - steps.len();
    if err_lines.len() != other {
        problems.push(format!(
            "agent/{level}: {} stderr lines, expected {other} note and progress lines",
            err_lines.len()
        ));
    }
}

/// One structured progress event as the script writes it, read without
/// the product's help: its kind, event name, the fields the ndjson
/// object must carry, and the budget line when one is given.
struct ProgressLine {
    kind: String,
    event: String,
    fields: Vec<(String, serde_json::Value)>,
}

/// The `progress` lines in written order.
fn progress_lines(script: &str) -> Result<Vec<ProgressLine>, String> {
    use serde_json::{Value, json};
    let mut out = Vec::new();
    for line in script.lines() {
        let fields: Vec<&str> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        let ["progress", kind, event, rest @ ..] = fields.as_slice() else {
            continue;
        };
        let number = |word: &str| -> Result<Value, String> {
            word.parse::<u64>()
                .map(|n| json!(n))
                .map_err(|_| format!("progress number {word:?}"))
        };
        let pairs: Vec<(&str, Value)> = match (*kind, *event, rest) {
            ("queue", "position", [n, options @ ..]) => {
                let mut ahead = Vec::new();
                let mut budget = Value::Null;
                for option in options {
                    if let Some(list) = option.strip_prefix("ahead=") {
                        for waiter in list.split(',') {
                            let parts: Vec<&str> = waiter.split('/').collect();
                            let [label, purpose, class] = parts.as_slice() else {
                                return Err(format!("ahead entry {waiter:?}"));
                            };
                            ahead.push(json!({"label": label, "purpose": purpose, "class": class}));
                        }
                    } else if let Some(line) = option.strip_prefix("budget=") {
                        budget = json!(line.replace('_', " "));
                    }
                }
                vec![
                    ("position", number(n)?),
                    ("ahead_of", Value::Array(ahead)),
                    ("budget", budget),
                ]
            }
            ("queue", "backfilled", [by, count]) => {
                vec![("by", json!(by)), ("count", number(count)?)]
            }
            ("queue", "granted", [id, ms]) => vec![("id", json!(id)), ("queued_ms", number(ms)?)],
            ("queue", "refused", [code, message @ ..]) => {
                vec![("code", json!(code)), ("message", json!(message.join(" ")))]
            }
            ("queue", "timeout", [ms]) => vec![("waited_ms", number(ms)?)],
            ("lease", "granted" | "released" | "revoked", [id]) => vec![("id", json!(id))],
            _ => return Err(format!("unrecognised progress line {line:?}")),
        };
        out.push(ProgressLine {
            kind: (*kind).to_owned(),
            event: (*event).to_owned(),
            fields: pairs
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        });
    }
    Ok(out)
}

/// The `queued <ms> <outcome>` line, if the script has one.
fn queued_line(script: &str) -> Result<Option<(u64, String)>, String> {
    let mut found = None;
    for line in script.lines() {
        let fields: Vec<&str> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        if let ["queued", ms, outcome] = fields.as_slice() {
            let ms = ms.parse().map_err(|_| format!("queued {ms:?}"))?;
            found = Some((ms, (*outcome).to_owned()));
        }
    }
    Ok(found)
}

/// Every admitted progress event: the ndjson object holds exactly the
/// script's fields; the stderr text line opens `<kind> <event>` and
/// shows the budget only when it blocks.
fn progress_payloads(
    level: &str,
    progress: &[ProgressLine],
    ndjson: &str,
    text_err: &str,
    problems: &mut Vec<String>,
) {
    if progress.is_empty() {
        return;
    }
    let admitted = admits(level, "queue");
    let objects: Vec<serde_json::Value> = ndjson
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|value| value.get("event").is_some())
        .collect();
    if !admitted {
        if !objects.is_empty() {
            problems.push(format!("ndjson/{level}: progress was emitted"));
        }
        return;
    }
    if objects.len() != progress.len() {
        problems.push(format!(
            "ndjson/{level}: {} progress objects, the script has {}",
            objects.len(),
            progress.len()
        ));
        return;
    }
    for (want, got) in progress.iter().zip(&objects) {
        let mut want_object = serde_json::Map::new();
        want_object.insert("schemaVersion".to_owned(), serde_json::json!(1));
        want_object.insert("type".to_owned(), serde_json::json!(want.kind));
        want_object.insert("event".to_owned(), serde_json::json!(want.event));
        for (name, value) in &want.fields {
            want_object.insert(name.clone(), value.clone());
        }
        let got_keys: Vec<&String> = got
            .as_object()
            .map(|o| o.keys().collect())
            .unwrap_or_default();
        let want_keys: Vec<&String> = want_object.keys().collect();
        if serde_json::Value::Object(want_object.clone()) != *got
            || got_keys.len() != want_keys.len()
        {
            problems.push(format!(
                "ndjson/{level}: progress {got} (the script gives {})",
                serde_json::Value::Object(want_object)
            ));
        }
    }
    let err_progress: Vec<&str> = text_err
        .lines()
        .filter(|line| {
            progress
                .iter()
                .any(|p| line.starts_with(&format!("{} {} ", p.kind, p.event)))
        })
        .collect();
    if err_progress.len() != progress.len() {
        problems.push(format!(
            "text/{level}: {} progress lines on stderr, the script has {}",
            err_progress.len(),
            progress.len()
        ));
    }
    for (want, line) in progress.iter().zip(&err_progress) {
        if !line.starts_with(&format!("{} {} ", want.kind, want.event)) {
            problems.push(format!(
                "text/{level}: {line:?} is not {} {}",
                want.kind, want.event
            ));
        }
        let budget = want
            .fields
            .iter()
            .find(|(name, _)| name == "budget")
            .and_then(|(_, value)| value.as_str());
        match budget {
            Some(budget) if !line.ends_with(&format!("; budget {budget}")) => problems.push(
                format!("text/{level}: {line:?} lacks the budget line {budget:?}"),
            ),
            None if line.contains("; budget ") => problems.push(format!(
                "text/{level}: {line:?} shows a budget that does not block"
            )),
            _ => {}
        }
    }
}

/// The json summary carries `queued_ms` and the queue outcome at every
/// level, or null when the script never queued.
fn queue_summary(
    level: &str,
    queued: Option<&(u64, String)>,
    json: &str,
    problems: &mut Vec<String>,
) {
    let Ok(document) = serde_json::from_str::<serde_json::Value>(json.trim()) else {
        return;
    };
    let summary = &document["verdict"]["summary"];
    let (want_ms, want_outcome) = match queued {
        Some((ms, outcome)) => (serde_json::json!(ms), serde_json::json!(outcome)),
        None => (serde_json::json!(0), serde_json::Value::Null),
    };
    if summary["queued_ms"] != want_ms || summary["queue_outcome"] != want_outcome {
        problems.push(format!(
            "json/{level}: summary queued_ms {} queue_outcome {} (the script gives {want_ms} {want_outcome})",
            summary["queued_ms"], summary["queue_outcome"]
        ));
    }
}

fn replay_at(
    replay: &Path,
    script: &Path,
    format: &str,
    level: &str,
    scratch: &Path,
) -> Result<(Option<i32>, String, String), String> {
    let state = scratch.join("state");
    let tmp = scratch.join("tmp");
    run::make_dir(&state)?;
    run::make_dir(&tmp)?;
    let output = Command::new(replay)
        .args(["--format", format, "--level", level])
        .arg(script)
        .current_dir(scratch)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", &tmp)
        .env("HOME", scratch)
        .env("XDG_STATE_HOME", &state)
        .env("LANG", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("spawn {}: {error}", replay.display()))?;
    Ok((
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

fn kinds_ndjson(stdout: &str) -> Result<Vec<String>, String> {
    stdout
        .lines()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line)
                .map_err(|error| format!("line {line:?} is not JSON: {error}"))
                .and_then(|value| kind_of(&value))
        })
        .collect()
}

fn kinds_json(stdout: &str) -> Result<Vec<String>, String> {
    let lines: Vec<&str> = stdout.lines().collect();
    let [line] = lines.as_slice() else {
        return Err(format!("{} lines, expected one document", lines.len()));
    };
    let document: serde_json::Value =
        serde_json::from_str(line).map_err(|error| format!("not JSON: {error}"))?;
    let events = document
        .get("events")
        .and_then(serde_json::Value::as_array)
        .ok_or("the document has no events list")?;
    let mut kinds = events.iter().map(kind_of).collect::<Result<Vec<_>, _>>()?;
    kinds.push(kind_of(
        document
            .get("verdict")
            .ok_or("the document has no verdict")?,
    )?);
    Ok(kinds)
}

fn kind_of(value: &serde_json::Value) -> Result<String, String> {
    value
        .get("type")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "an event has no type".to_owned())
}

/// `kind:count` pairs in first-seen order.
fn tally(kinds: &[String]) -> String {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for kind in kinds {
        match counts.iter_mut().find(|(name, _)| name == kind) {
            Some((_, count)) => *count += 1,
            None => counts.push((kind.clone(), 1)),
        }
    }
    counts
        .iter()
        .map(|(kind, count)| format!("{kind}:{count}"))
        .collect::<Vec<_>>()
        .join(",")
}
