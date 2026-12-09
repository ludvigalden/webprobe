//! The report suite: outcome scripts replayed through the report crate's
//! replay tool, each checked against an exit transcribed by hand, plus
//! the reachability ledger that says how every exit row and precedence
//! pair is proven.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::manifest::{self, Case};
use crate::{Selection, run};

/// The ratified total precedence order, highest first. Signals share a
/// rank and form one class in the pair list.
const ORDER: [&str; 8] = ["6", "2", "130/143", "4", "3", "1", "5", "0"];

/// The exit rows: every code the table defines.
const ROWS: [&str; 9] = ["0", "1", "2", "3", "4", "5", "6", "130", "143"];

/// The fixture sets the suite must hold, each non-empty.
const SETS: [&str; 14] = [
    "retryable",
    "cache-key",
    "precedence",
    "absent-target",
    "example-c",
    "vacuity",
    "elisions",
    "cells",
    "levels",
    "redaction",
    "persistence",
    "queue",
    "diff",
    "captures",
];

/// The replay tool's own failure, which is also how it refuses a run
/// whose records contradict themselves.
const REFUSED: i32 = 125;

/// Options naming one summary line, matched exactly after its prefix.
const LINES: [(&str, &str); 7] = [
    ("sites", "sites "),
    ("not-run", "not-run "),
    ("waits", "duration waits: "),
    ("optional", "optional misses: "),
    ("eval", "eval uses: "),
    ("skipped", "matrix cells skipped: "),
    ("limits", "limits "),
];

/// Every elision class needs at least one with/without pair whose name
/// carries it.
const ELISION_PAIRS: [&str; 5] = [
    "duration-wait",
    "optional-miss",
    "eval",
    "init-script",
    "matrix-cell-skipped",
];

const STATES: [&str; 3] = ["binary", "report", "declared-unconstructible"];

/// What the report suite found.
pub(crate) struct Outcome {
    pub(crate) selected: usize,
    pub(crate) passed: usize,
    pub(crate) per_set: BTreeMap<String, (usize, usize)>,
    pub(crate) failures: Vec<String>,
    pub(crate) ledger: BTreeMap<String, usize>,
}

/// The suite's cases, each named as its verdict line spells it.
fn cases(dir: &Path) -> Result<Vec<Case>, String> {
    Ok(manifest::cases(dir)?
        .into_iter()
        .map(|mut case| {
            case.name = format!("report/{}", case.name);
            case
        })
        .collect())
}

/// The names of the suite's cases.
pub(crate) fn names(dir: &Path) -> Result<Vec<String>, String> {
    Ok(cases(dir)?.into_iter().map(|case| case.name).collect())
}

/// Census the suite and ledger, then replay the selected cases, each in
/// its own scratch directory under `scratch`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn suite(
    replay: &Path,
    binary: &Path,
    dir: &Path,
    vet: &[Case],
    selection: &Selection,
    scratch: &Path,
    keep: bool,
) -> Result<Outcome, String> {
    let cases = cases(dir)?;
    let mut failures = census(dir, &cases)?;
    let ledger = manifest::ledger(&dir.join("reachability.txt"))?;
    let drive = drive_manifest(&dir.join("..").join("drive").join("expect.txt"))?;
    failures.extend(reachability(&ledger, &cases, vet, &drive));
    let mut states = BTreeMap::new();
    for row in &ledger {
        *states.entry(row.state.clone()).or_default() += 1;
    }

    let selected: Vec<&Case> = cases
        .iter()
        .filter(|case| selection.takes(&case.name))
        .collect();
    let mut passed = 0;
    let mut per_set: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (index, case) in selected.iter().enumerate() {
        let case_dir = scratch.join(format!("report-{index:03}"));
        let outcome = one(replay, binary, dir, case, &case_dir);
        let tally = per_set.entry(case.category.clone()).or_default();
        tally.0 += 1;
        match outcome {
            Ok(note) => {
                tally.1 += 1;
                passed += 1;
                println!("pass  {}{note}", case.name);
            }
            Err(why) => {
                println!("FAIL  {}  {why}", case.name);
                failures.push(format!("{}: {why}", case.name));
            }
        }
        if keep {
            println!("      scratch {}", case_dir.display());
        } else {
            let _ = fs::remove_dir_all(&case_dir);
        }
    }
    Ok(Outcome {
        selected: selected.len(),
        passed,
        per_set,
        failures,
        ledger: states,
    })
}

/// Replay one script with a fenced environment whose state home is the
/// case's scratch, and compare the exit, cause and stdout.
fn one(
    replay: &Path,
    binary: &Path,
    dir: &Path,
    case: &Case,
    scratch: &Path,
) -> Result<String, String> {
    let script = dir.join(&case.category).join(&case.id);
    if case.category == "levels" {
        return crate::levels::one(replay, &script, case, scratch);
    }
    if case.category == "redaction" {
        return crate::redaction::one(replay, &script, case, scratch);
    }
    if case.category == "diff" {
        return diff_one(binary, replay, dir, case, scratch);
    }
    let state = scratch.join("state");
    let tmp = scratch.join("tmp");
    run::make_dir(&state)?;
    run::make_dir(&tmp)?;
    let args = [script.to_string_lossy().into_owned()];
    let mut command = run::command_for(replay, case, &args)?;
    let output = command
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
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    let mut problems = Vec::new();
    let exit = output.status.code();
    if case.exit == REFUSED {
        refused(case, exit, &stdout, &stderr, &state, &mut problems);
        return if problems.is_empty() {
            Ok(format!("  refused ({REFUSED})"))
        } else {
            Err(problems.join("; "))
        };
    }
    if exit != Some(case.exit) {
        problems.push(format!(
            "exit {} (expected {})",
            exit.map_or("signal".to_owned(), |code| code.to_string()),
            case.exit
        ));
    }
    if !stdout.starts_with(&format!("exit {} ", case.exit)) {
        problems.push("stdout does not report the expected exit".to_owned());
    }
    let cause = stdout
        .lines()
        .find_map(|line| line.strip_prefix("cause "))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .unwrap_or("");
    let expected = case.codes.first().map_or("-", String::as_str);
    if cause != expected {
        problems.push(format!("cause {cause:?} (expected {expected:?})"));
    }
    if let Some(want) = case.option("retryable") {
        let got = stdout
            .lines()
            .find_map(|line| line.strip_prefix("retryable "))
            .unwrap_or("");
        if got != want {
            problems.push(format!("retryable {got:?} (expected {want:?})"));
        }
    }
    if let Some(want) = case.option("cache_key") {
        let got = stdout
            .lines()
            .find_map(|line| line.strip_prefix("cache_key "))
            .unwrap_or("");
        if got != want {
            problems.push(format!("cache_key {got:?} (expected {want:?})"));
        }
    }
    if let Some(needle) = case.option("stdout")
        && !stdout.contains(needle)
    {
        problems.push(format!("stdout lacks {needle:?}"));
    }
    for (key, prefix) in LINES {
        let Some(want) = case.option(key) else {
            continue;
        };
        match stdout.lines().find_map(|line| line.strip_prefix(prefix)) {
            Some(got) if got == want => {}
            Some(got) => problems.push(format!("{key} {got:?} (expected {want:?})")),
            None => problems.push(format!("stdout has no {prefix:?} line")),
        }
    }
    if let Some(want) = case.option("suspect") {
        let flagged: Vec<&str> = stdout
            .lines()
            .filter_map(|line| line.strip_prefix("suspect-zero-duration "))
            .collect();
        let got = if flagged.is_empty() {
            "-".to_owned()
        } else {
            flagged.join(",")
        };
        if got != want {
            problems.push(format!("suspect-zero-duration {got:?} (expected {want:?})"));
        }
    }
    persisted(&state, &stdout, &mut problems);
    tree_artifacts(case, &state, &mut problems);
    let staged = fs::read_dir(&tmp)
        .map_err(|error| format!("{}: {error}", tmp.display()))?
        .count();
    if staged != 0 {
        problems.push(format!("{staged} temporary files left behind"));
    }
    if case.option("format") == Some("json")
        && case.option("mark").is_some_and(|what| what.contains("seq"))
    {
        // b's steps were marked: each reads seq null, none a number.
        let document: serde_json::Value = serde_json::from_str(stdout.trim())
            .map_err(|error| format!("the json diff is not JSON: {error}"))?;
        let seqs: Vec<&serde_json::Value> = document
            .get("steps")
            .or_else(|| document["verdict"].get("steps"))
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|step| step["b"].get("seq"))
            .collect();
        if seqs.is_empty() || seqs.iter().any(|seq| !seq.is_null()) {
            problems.push(format!("a marked seq is not null in the diff: {seqs:?}"));
        }
    }
    if problems.is_empty() {
        Ok(format!("  exit {}", case.exit))
    } else {
        let first = stderr.lines().next().unwrap_or("");
        Err(format!("{}; stderr: {first}", problems.join("; ")))
    }
}

/// The run directory one replay left. Each side gets its own state
/// home, so a script replayed twice still names exactly one directory.
fn replayed(
    replay: &Path,
    case: &Case,
    scratch: &Path,
    script: &Path,
    tag: &str,
) -> Result<PathBuf, String> {
    let state = scratch.join(format!("state-{tag}"));
    let tmp = scratch.join(format!("tmp-{tag}"));
    run::make_dir(&state)?;
    run::make_dir(&tmp)?;
    let args = [script.to_string_lossy().into_owned()];
    let mut command = run::command_for(replay, case, &args)?;
    let output = command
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
    if !output.status.success() && output.status.code() != Some(1) {
        return Err(format!(
            "the replay of {} exited {:?}: {}",
            script.display(),
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
                .lines()
                .next()
                .unwrap_or("")
        ));
    }
    let runs = state.join("webprobe-report-replay").join("runs");
    let mut dirs: Vec<PathBuf> = fs::read_dir(&runs)
        .map_err(|error| format!("{}: {error}", runs.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    match dirs.len() {
        1 => Ok(dirs.pop().unwrap_or_else(|| scratch.to_path_buf())),
        other => Err(format!(
            "{other} replay directories under {}, want 1",
            runs.display()
        )),
    }
}

/// One diff case: replay the two scripts into real run directories,
/// then run the binary's `diff` over them and judge its exit and its
/// stdout needles.
fn diff_one(
    binary: &Path,
    replay: &Path,
    dir: &Path,
    case: &Case,
    scratch: &Path,
) -> Result<String, String> {
    let a_script = dir.join("diff").join(case.option("a").unwrap_or(&case.id));
    let b_script = dir.join("diff").join(
        case.option("b")
            .unwrap_or(case.option("a").unwrap_or(&case.id)),
    );
    let a = replayed(replay, case, scratch, &a_script, "a")?;
    let mut operands = vec![a.to_string_lossy().into_owned()];
    if case.option("operands") != Some("1") {
        let second = match case.option("path") {
            Some(named) => named.to_owned(),
            None => {
                let b = replayed(replay, case, scratch, &b_script, "b")?;
                if let Some(what) = case.option("corrupt") {
                    corrupt(&b, what)?;
                }
                if let Some(what) = case.option("mark") {
                    mark(&b, what)?;
                }
                if case.option("absent") == Some("run.json")
                    && let Err(error) = fs::remove_file(b.join("run.json"))
                {
                    return Err(format!("{}: {error}", b.join("run.json").display()));
                }
                b.to_string_lossy().into_owned()
            }
        };
        operands.push(second);
    }
    let mut args: Vec<String> = std::iter::once("diff".to_owned()).chain(operands).collect();
    if case.option("format") == Some("json") {
        args.extend(["--format".to_owned(), "json".to_owned()]);
    }
    let mut command = run::command_for(binary, case, &args)?;
    let output = command
        .current_dir(scratch)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", scratch)
        .env("HOME", scratch)
        .env("LANG", "C")
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("spawn {}: {error}", binary.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let mut problems = Vec::new();
    if output.status.code() != Some(case.exit) {
        problems.push(format!(
            "exit {} (expected {})",
            output
                .status
                .code()
                .map_or("-".to_owned(), |code| code.to_string()),
            case.exit
        ));
    }
    if let Some(needle) = case.option("stdout")
        && !stdout.contains(needle)
    {
        problems.push(format!("stdout lacks {needle:?}"));
    }
    if let Some(needle) = case.option("stdout-lacks")
        && stdout.contains(needle)
    {
        problems.push(format!("stdout holds {needle:?}"));
    }
    if problems.is_empty() {
        Ok(format!("  exit {}", case.exit))
    } else {
        Err(format!(
            "{}; stdout {:?}, stderr {:?}",
            problems.join("; "),
            stdout.lines().next().unwrap_or(""),
            stderr.lines().next().unwrap_or("")
        ))
    }
}

/// Break one run record the case names, so the diff meets a malformed
/// artifact instead of a healthy one.
fn corrupt(b: &Path, what: &str) -> Result<(), String> {
    match what {
        "result" => {
            let path = b.join("result.json");
            fs::write(&path, b"{ not json").map_err(|error| format!("{}: {error}", path.display()))
        }
        other => Err(format!("corrupt={other} names no known record")),
    }
}

/// Write the redaction marker where a bound secret equal to the figure
/// would have: `seq` over every step's number, `tally` over the
/// summary's `steps` count and `duration_wait_ms` elision tally, as a
/// run whose secret equalled them leaves them.
fn mark(b: &Path, what: &str) -> Result<(), String> {
    let path = b.join("result.json");
    let bytes = fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut doc: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    let marker = serde_json::json!("«secret:pin»");
    for kind in what.split(',') {
        match kind {
            "seq" => {
                for event in doc["events"].as_array_mut().into_iter().flatten() {
                    if event.get("seq").is_some() {
                        event["seq"] = marker.clone();
                    }
                }
            }
            "tally" => {
                let summary = &mut doc["verdict"]["summary"];
                summary["counts"]["steps"] = marker.clone();
                summary["elisions"]["duration_wait_ms"] = marker.clone();
            }
            other => return Err(format!("mark={other} names no known figure")),
        }
    }
    fs::write(&path, doc.to_string()).map_err(|error| format!("{}: {error}", path.display()))
}

/// A refused run computes no verdict: the replay prints nothing to
/// stdout, persists nothing, and names the contradiction on stderr.
fn refused(
    case: &Case,
    exit: Option<i32>,
    stdout: &str,
    stderr: &str,
    state: &Path,
    problems: &mut Vec<String>,
) {
    if exit != Some(REFUSED) {
        problems.push(format!(
            "exit {} (expected the refusal {REFUSED})",
            exit.map_or("signal".to_owned(), |code| code.to_string())
        ));
    }
    if !stdout.is_empty() {
        problems.push("a refused run printed a verdict".to_owned());
    }
    match case.option("stderr") {
        Some(needle) if stderr.contains(needle) => {}
        Some(needle) => problems.push(format!(
            "stderr lacks {needle:?}: {}",
            stderr.lines().next().unwrap_or("")
        )),
        None => problems.push("a refusal case must name its stderr= reason".to_owned()),
    }
    if state.join("webprobe-report-replay").exists() {
        problems.push("a refused run persisted a run directory".to_owned());
    }
}

/// The replay wrote exactly one run directory, inside the scratch state
/// home, holding the verdict it printed.
fn persisted(state: &Path, stdout: &str, problems: &mut Vec<String>) {
    let runs = state.join("webprobe-report-replay").join("runs");
    let dirs: Vec<PathBuf> = fs::read_dir(&runs)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .collect()
        })
        .unwrap_or_default();
    let [dir] = dirs.as_slice() else {
        problems.push(format!("expected one run directory, found {}", dirs.len()));
        return;
    };
    match fs::read_to_string(dir.join("verdict.txt")) {
        Ok(text) if text == stdout => {}
        Ok(_) => problems.push("verdict.txt differs from stdout".to_owned()),
        Err(error) => problems.push(format!("verdict.txt: {error}")),
    }
}

/// The declared artifacts a persistence case pins: present ones are
/// files with their bytes, absent ones are nowhere in the tree.
fn tree_artifacts(case: &Case, state: &Path, problems: &mut Vec<String>) {
    let Some(dir) = run_dir(state) else {
        return;
    };
    for (key, must_exist) in [("tree-present", true), ("tree-absent", false)] {
        let Some(rel) = case.option(key) else {
            continue;
        };
        let path = dir.join(rel);
        let exists = path.is_file();
        if exists != must_exist {
            problems.push(format!(
                "{key} {rel}: {}",
                if must_exist {
                    "not a file in the run tree"
                } else {
                    "exists"
                }
            ));
        }
    }
}

/// The one run directory the replay left, if any.
fn run_dir(state: &Path) -> Option<PathBuf> {
    let runs = state.join("webprobe-report-replay").join("runs");
    let mut dirs: Vec<PathBuf> = fs::read_dir(&runs)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    match dirs.len() {
        1 => dirs.pop(),
        _ => None,
    }
}

/// Every set exists and is non-empty, every script is listed once, and
/// no Example C variant expects a pass.
fn census(dir: &Path, cases: &[Case]) -> Result<Vec<String>, String> {
    let mut failures = Vec::new();
    for set in SETS {
        let count = cases.iter().filter(|case| case.category == set).count();
        if count == 0 {
            failures.push(format!(
                "report set {set} has no cases; an empty set is never a pass"
            ));
        }
    }
    let mut listed = BTreeSet::new();
    for case in cases {
        if !listed.insert(dir.join(&case.category).join(&case.id)) {
            failures.push(format!("{}: case listed twice", case.name));
        }
        if case.codes.len() > 1 {
            failures.push(format!("{}: a case names at most one cause", case.name));
        }
        if case.category == "example-c" && case.exit == 0 {
            failures.push(format!(
                "{}: an Example C variant expects exit 0; no null walk may pass",
                case.name
            ));
        }
        if case.category != "diff" && matches!(case.exit, 0 | 5) && skips_a_cell(dir, case)? {
            failures.push(format!(
                "{}: a run with a skipped cell expects exit {}; a skip follows a \
                 failure, an error or an infrastructure failure and never passes",
                case.name, case.exit
            ));
        }
    }
    failures.extend(pairs(cases));
    // A diff case's operand scripts are fixtures too: they count by
    // their a= and b= options, not by their case ids.
    for case in cases.iter().filter(|case| case.category == "diff") {
        for key in ["a", "b"] {
            if let Some(named) = case.option(key) {
                listed.insert(dir.join("diff").join(named));
            }
        }
    }
    for set in SETS {
        let set_dir = dir.join(set);
        let Ok(entries) = fs::read_dir(&set_dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "outcome") && !listed.contains(&path) {
                failures.push(format!("{} is in no expect.txt", path.display()));
            }
        }
    }
    Ok(failures)
}

/// Whether the case's script skips a matrix cell.
fn skips_a_cell(dir: &Path, case: &Case) -> Result<bool, String> {
    let path = dir.join(&case.category).join(&case.id);
    let text = fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(text.lines().any(|line| {
        let fields: Vec<&str> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        matches!(fields.as_slice(), ["cell", "bail" | "infra", ..])
    }))
}

/// Every `with-*` elision case has a `without-*` partner with the same
/// exit and cause, and every elision class has such a pair.
fn pairs(cases: &[Case]) -> Vec<String> {
    let mut failures = Vec::new();
    let elisions: Vec<&Case> = cases.iter().filter(|c| c.category == "elisions").collect();
    let mut covered = BTreeSet::new();
    for case in &elisions {
        let Some(rest) = case.id.strip_prefix("with-") else {
            continue;
        };
        let partner = format!("without-{rest}");
        match elisions.iter().find(|other| other.id == partner) {
            None => failures.push(format!("{}: no {partner} partner", case.name)),
            Some(other) if other.exit != case.exit || other.codes != case.codes => {
                failures.push(format!(
                    "{}: exit {} cause {:?}, but {partner} gives exit {} cause {:?}; \
                     an elision never changes the code",
                    case.name, case.exit, case.codes, other.exit, other.codes
                ));
            }
            Some(_) => {
                for class in ELISION_PAIRS {
                    if rest.contains(class) {
                        covered.insert(class);
                    }
                }
            }
        }
    }
    for class in ELISION_PAIRS {
        if !covered.contains(class) {
            failures.push(format!(
                "report set elisions has no with/without pair for {class}"
            ));
        }
    }
    failures
}

/// The drive suite's manifest: each real-browser census case and the
/// exit its `exit=` names. Cases without `exit=` witness no exit row;
/// the report suite never runs a drive case, it checks the ledger's
/// drive witnesses against this list.
fn drive_manifest(path: &Path) -> Result<BTreeMap<String, i32>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut words = line.split_whitespace();
        let Some(name) = words.next() else {
            continue;
        };
        if let Some(exit) = words.find_map(|word| {
            word.strip_prefix("exit=")
                .and_then(|e| e.parse::<i32>().ok())
        }) {
            out.insert(name.to_owned(), exit);
        }
    }
    Ok(out)
}

/// The ledger names every exit row and precedence pair exactly once
/// with a known state, each `binary` entry points at a vet or drive
/// case with the right exit, and each row and pair has a precedence
/// case whose exit agrees with the order.
fn reachability(
    ledger: &[manifest::Reach],
    cases: &[Case],
    vet: &[Case],
    drive: &BTreeMap<String, i32>,
) -> Vec<String> {
    let mut failures = Vec::new();
    let mut wanted: BTreeMap<String, i32> = BTreeMap::new();
    for row in ROWS {
        wanted.insert(format!("row={row}"), row.parse().unwrap_or(-1));
    }
    for (high, upper) in ORDER.iter().enumerate() {
        for lower in &ORDER[high + 1..] {
            let winner = upper.split('/').next().unwrap_or(upper);
            wanted.insert(
                format!("pair={upper}>{lower}"),
                winner.parse().unwrap_or(-1),
            );
        }
    }

    let mut seen = BTreeSet::new();
    for row in ledger {
        let Some(&exit) = wanted.get(&row.key) else {
            failures.push(format!(
                "reachability: {} is not an exit row or precedence pair",
                row.key
            ));
            continue;
        };
        if !seen.insert(row.key.clone()) {
            failures.push(format!("reachability: {} is listed twice", row.key));
        }
        if !STATES.contains(&row.state.as_str()) {
            failures.push(format!(
                "reachability: {} is unclassified (state {:?})",
                row.key, row.state
            ));
            continue;
        }
        if row.state == "binary" {
            // A binary row names at least one witness — a vet case or a
            // drive case — and every witness it names must exist with
            // the row's exit.
            let named = row
                .options
                .iter()
                .filter(|(key, _)| key.as_str() == "vet" || key.as_str() == "drive");
            let mut any = false;
            for (key, value) in named {
                if value.is_empty() {
                    failures.push(format!(
                        "reachability: {} is binary but its {key}= names nothing",
                        row.key
                    ));
                    any = true;
                    continue;
                }
                match key.as_str() {
                    "vet" => match vet.iter().find(|case| &case.name == value) {
                        None => failures.push(format!(
                            "reachability: {}: vet case {value} does not exist",
                            row.key
                        )),
                        Some(case) if case.exit != exit => failures.push(format!(
                            "reachability: {}: vet case {value} expects exit {}, not {exit}",
                            row.key, case.exit
                        )),
                        Some(_) => {}
                    },
                    _ => match drive.get(value) {
                        None => failures.push(format!(
                            "reachability: {}: drive case {value} does not exist",
                            row.key
                        )),
                        Some(want) if *want != exit => failures.push(format!(
                            "reachability: {}: drive case {value} expects exit {want}, not {exit}",
                            row.key
                        )),
                        Some(_) => {}
                    },
                }
                any = true;
            }
            if !any {
                failures.push(format!(
                    "reachability: {} is binary but names no vet= or drive= witness",
                    row.key
                ));
            }
        } else {
            let detail = if row.state == "report" {
                "owner"
            } else {
                "reason"
            };
            let named = row.options.get(detail).filter(|value| !value.is_empty());
            if named.is_none() {
                failures.push(format!(
                    "reachability: {} is {} but names no {detail}=",
                    row.key, row.state
                ));
            }
        }
    }
    // A vet case that witnesses a row or pair pins the ledger: the entry
    // must be `binary` and name that case, so a constructible entry
    // cannot be demoted unnoticed.
    for case in vet {
        let Some(witnessed) = case.option("witness") else {
            continue;
        };
        let kind = if witnessed.contains('>') {
            "pair"
        } else {
            "row"
        };
        let key = format!("{kind}={witnessed}");
        let named = ledger.iter().any(|row| {
            row.key == key
                && row.state == "binary"
                && row.options.get("vet").map(String::as_str) == Some(case.name.as_str())
        });
        if !named {
            failures.push(format!(
                "reachability: {} witnesses {key}, which must be `binary` with vet={}",
                case.name, case.name
            ));
        }
    }
    for (key, exit) in &wanted {
        if !seen.contains(key) {
            failures.push(format!(
                "reachability: {key} is missing; every row and pair needs a state"
            ));
        }
        let shown: Vec<&Case> = cases
            .iter()
            .filter(|case| case.category == "precedence")
            .filter(|case| {
                let (kind, value) = key.split_once('=').unwrap_or((key, ""));
                case.option(kind) == Some(value)
            })
            .collect();
        match shown.as_slice() {
            [case] if case.exit == *exit => {}
            [case] => failures.push(format!(
                "reachability: {key}: {} expects exit {}, but the order gives {exit}",
                case.name, case.exit
            )),
            [] => failures.push(format!("reachability: {key} has no precedence case")),
            _ => failures.push(format!("reachability: {key} has several precedence cases")),
        }
    }
    failures
}
