//! The redaction set: each script binds secrets and replays at every
//! format and level. The oracle is the script's own secret-literal
//! list, recoded by the harness; no secret byte may appear in any
//! output or scratch file.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::manifest::Case;
use crate::run;

const FORMATS: [&str; 4] = ["text", "ndjson", "json", "agent"];
const LEVELS: [&str; 4] = ["quiet", "steps", "trace", "debug"];

/// The infra exit a run takes when redaction itself fails: the funnel
/// refuses to write, never passes the event through.
const REDACTION_FAILED: i32 = 4;

/// A redaction failure prints no verdict, persists no run directory,
/// and names `redaction-failed` on stderr.
fn failed_closed(
    scratch: &Path,
    exit: Option<i32>,
    stdout: &str,
    stderr: &str,
    problems: &mut Vec<String>,
) {
    if exit != Some(REDACTION_FAILED) {
        problems.push(format!(
            "exit {} (expected {REDACTION_FAILED}, redaction-failed)",
            exit.map_or("signal".to_owned(), |code| code.to_string())
        ));
    }
    if !stdout.is_empty() {
        problems.push("a failed redaction printed output".to_owned());
    }
    if !stderr.contains("redaction-failed") {
        problems.push("stderr does not name redaction-failed".to_owned());
    }
    if scratch.join("state/webprobe-report-replay").exists() {
        problems.push("a failed redaction persisted a run directory".to_owned());
    }
}

/// One bound secret, as the script declares it.
struct Declaration {
    value: String,
}

/// What the harness derived from the script: the secret forms to scan
/// for, the declared artifacts, and which of them hold secret bytes.
struct Oracle {
    forms: Vec<String>,
    artifacts: Vec<(String, String)>,
    /// Artifact names whose content holds a secret form.
    planted: Vec<String>,
    /// A form appears outside its own declaration line, so redaction is
    /// exercised rather than declared in vain.
    exercised: bool,
}

fn oracle(script: &str) -> Result<Oracle, String> {
    let mut declarations = Vec::new();
    let mut artifacts = Vec::new();
    for line in script.lines() {
        let fields: Vec<&str> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        match fields.as_slice() {
            ["secret", _, _, value] => {
                declarations.push(Declaration {
                    value: (*value).to_owned(),
                });
            }
            ["artifact", name, text @ ..] if !text.is_empty() => {
                artifacts.push(((*name).to_owned(), text.join(" ")));
            }
            _ => {}
        }
    }
    if declarations.is_empty() {
        return Err("a redaction script binds no secret; the scan would be vacuous".to_owned());
    }
    let forms: Vec<String> = declarations
        .iter()
        .flat_map(|secret| forms_of(&secret.value))
        .collect();
    let mut planted = Vec::new();
    for (name, content) in &artifacts {
        if forms.iter().any(|form| content.contains(form)) {
            planted.push(name.clone());
        }
    }
    // Every line but the declarations: if no form is used elsewhere, the
    // funnel never redacts anything this case checks.
    let body: String = script
        .lines()
        .filter(|line| {
            let fields: Vec<&str> = line
                .split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect();
            !matches!(fields.as_slice(), ["secret", ..])
        })
        .collect::<Vec<_>>()
        .join("\n");
    let exercised = forms.iter().any(|form| body.contains(form));
    Ok(Oracle {
        forms,
        artifacts,
        planted,
        exercised,
    })
}

/// The literal, URL-encoded and base64 forms of one secret, computed by
/// the harness's own hand-written encoders.
fn forms_of(value: &str) -> Vec<String> {
    vec![value.to_owned(), url_encode(value), base64(value)]
}

fn url_encode(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char);
            }
            byte => {
                out.push('%');
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0xf) as usize] as char);
            }
        }
    }
    out
}

fn base64(value: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = value.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let triple = (u32::from(chunk[0]) << 16)
            | chunk.get(1).map_or(0, |b| u32::from(*b) << 8)
            | chunk.get(2).map_or(0, |b| u32::from(*b));
        out.push(TABLE[(triple >> 18 & 0x3f) as usize] as char);
        out.push(TABLE[(triple >> 12 & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(triple >> 6 & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// The first secret form found in `bytes`, if any.
fn leak<'a>(bytes: &[u8], forms: &'a [String]) -> Option<&'a str> {
    forms
        .iter()
        .find(|form| !form.is_empty() && contains(bytes, form.as_bytes()))
        .map(String::as_str)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.len() <= haystack.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Every file under `dir`, except the quarantine directory: a
/// quarantined artifact is withheld, not output, and still holds the
/// bytes it was withheld for.
fn scan_tree(dir: &Path, forms: &[String]) -> Vec<String> {
    let mut problems = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return problems;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path
            .components()
            .any(|part| part.as_os_str() == "quarantine")
        {
            continue;
        }
        if path.is_dir() {
            problems.extend(scan_tree(&path, forms));
        } else if let Ok(bytes) = fs::read(&path) {
            if let Some(form) = forms
                .iter()
                .find(|form| crate::run::file_holds(&path, &bytes, form.as_bytes()))
            {
                problems.push(format!("{} holds secret bytes ({form:?})", path.display()));
            }
            if crate::run::json_malformed(&path, &bytes) {
                problems.push(format!("{} is not well-formed JSON", path.display()));
            }
        }
    }
    problems
}

/// Replay one redaction script: once for the verdict record, then at
/// every format and level, scanning every output and scratch file
/// against the oracle forms.
pub(crate) fn one(
    replay: &Path,
    script: &Path,
    case: &Case,
    scratch: &Path,
) -> Result<String, String> {
    let text =
        fs::read_to_string(script).map_err(|error| format!("{}: {error}", script.display()))?;
    let oracle = oracle(&text)?;
    let mut problems = Vec::new();
    if !oracle.exercised {
        problems.push(
            "no secret form is used outside its declaration; the funnel redacts nothing here"
                .to_owned(),
        );
    }
    let quarantined = case.option("quarantined").unwrap_or("0");
    let want_quarantined: usize = quarantined
        .parse()
        .map_err(|_| format!("quarantined={quarantined} is not a number"))?;
    if want_quarantined != oracle.planted.len() {
        problems.push(format!(
            "quarantined={want_quarantined}, but the script plants {} artifact(s) with secret bytes",
            oracle.planted.len()
        ));
    }

    // The verdict record, the run directory it persisted, and the
    // quarantine the leak scan left behind.
    let at = scratch.join("record");
    let (exit, stdout, stderr) = replay_at(replay, script, &at, &[])?;
    if case.exit == REDACTION_FAILED {
        failed_closed(&at, exit, &stdout, &stderr, &mut problems);
    } else {
        check_case(case, exit, &stdout, &mut problems);
        check_run_dir(&at, &oracle, want_quarantined, &stdout, &mut problems);
    }
    problems.extend(verify(&at, &oracle, case.exit, exit, &stdout, &stderr));

    // Every format x level combination must hold the same exit and
    // leak no secret bytes anywhere the run touched.
    for format in FORMATS {
        for level in LEVELS {
            let at = scratch.join(format!("{format}-{level}"));
            let flags = [
                "--format".to_owned(),
                format.to_owned(),
                "--level".to_owned(),
                level.to_owned(),
            ];
            let (exit, stdout, stderr) = replay_at(replay, script, &at, &flags)?;
            let note = verify(&at, &oracle, case.exit, exit, &stdout, &stderr);
            if !note.is_empty() {
                problems.push(format!("{format}/{level}: {}", note.join("; ")));
            }
        }
    }

    if problems.is_empty() {
        Ok(format!(
            "  exit {} with {} form(s) clean at 16 combinations",
            case.exit,
            oracle.forms.len()
        ))
    } else {
        Err(problems.join("; "))
    }
}

/// The case-level expectations: exit, cause and any `stdout=` substring.
fn check_case(case: &Case, exit: Option<i32>, stdout: &str, problems: &mut Vec<String>) {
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
    if let Some(needle) = case.option("stdout")
        && !stdout.contains(needle)
    {
        problems.push(format!("stdout lacks {needle:?}"));
    }
    if let Some(want) = case.option("limits") {
        match stdout.lines().find_map(|line| line.strip_prefix("limits ")) {
            Some(got) if got == want => {}
            Some(got) => problems.push(format!("limits {got:?} (expected {want:?})")),
            None => problems.push("stdout has no limits line".to_owned()),
        }
    }
}

/// The withheld artifacts: present under quarantine names, absent at
/// their own names, and their original names are not printed.
fn check_run_dir(
    scratch: &Path,
    oracle: &Oracle,
    want_quarantined: usize,
    stdout: &str,
    problems: &mut Vec<String>,
) {
    let runs = scratch.join("state/webprobe-report-replay/runs");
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
    for index in 1..=want_quarantined {
        if !dir
            .join("quarantine")
            .join(format!("quarantined-{index}"))
            .is_file()
        {
            problems.push(format!(
                "quarantined-{index} is missing; the hit was not withheld"
            ));
        }
        if !stdout.contains(&format!("withheld quarantined-{index}")) {
            problems.push(format!("stdout does not list quarantined-{index}"));
        }
    }
    for (name, _) in &oracle.artifacts {
        let file = dir.join("artifacts").join(name);
        let planted = oracle.planted.contains(name);
        if planted && file.exists() {
            problems.push(format!(
                "{name} is still present at its own name; it was not withheld"
            ));
        }
        if !planted && !file.exists() {
            problems.push(format!(
                "{name} was withheld although it holds no secret bytes"
            ));
        }
        if planted && stdout.contains(name.as_str()) {
            problems.push(format!(
                "{name} is named in stdout; a withheld artifact is not printed"
            ));
        }
    }
}

/// One replay run's leak checks: the exit meets the case's expectation,
/// and the outputs and every scratch file hold no oracle form.
fn verify(
    scratch: &Path,
    oracle: &Oracle,
    expected: i32,
    exit: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> Vec<String> {
    let mut problems = Vec::new();
    if exit != Some(expected) {
        problems.push(format!(
            "exit {} (expected {expected})",
            exit.map_or("signal".to_owned(), |code| code.to_string())
        ));
    }
    if let Some(form) = leak(stdout.as_bytes(), &oracle.forms) {
        problems.push(format!("stdout holds secret bytes ({form:?})"));
    }
    if let Some(form) = leak(stderr.as_bytes(), &oracle.forms) {
        problems.push(format!("stderr holds secret bytes ({form:?})"));
    }
    problems.extend(scan_tree(scratch, &oracle.forms));
    problems
}

fn replay_at(
    replay: &Path,
    script: &Path,
    scratch: &Path,
    flags: &[String],
) -> Result<(Option<i32>, String, String), String> {
    let state = scratch.join("state");
    let tmp = scratch.join("tmp");
    run::make_dir(&state)?;
    run::make_dir(&tmp)?;
    let mut command = Command::new(replay);
    command
        .args(flags)
        .arg(script)
        .current_dir(scratch)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", &tmp)
        .env("HOME", scratch)
        .env("XDG_STATE_HOME", &state)
        .env("LANG", "C")
        .stdin(Stdio::null());
    let output = command
        .output()
        .map_err(|error| format!("spawn {}: {error}", replay.display()))?;
    Ok((
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}
