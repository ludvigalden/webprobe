//! `ready`: whether the browser a class runs on is installed, read
//! from `webprobe doctor --format json`. Doctor's own exit cannot
//! answer for one class: it is 4 when any check fails, another class's
//! included.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::{Class, Failure};

/// The class's check is not ok.
const NOT_READY: u8 = 1;

/// Doctor could not be run, or its answer could not be read.
const NO_ANSWER: u8 = 4;

/// Where the JavaScript packages also look for the binary.
const BINARY_ENV: &str = "WEBPROBE_BINARY_PATH";

impl Class {
    /// The doctor check that speaks for the class's default browser.
    fn check(self) -> &'static str {
        match self {
            Class::Full => "current:chromium",
            Class::Light => "current:lightpanda",
        }
    }
}

fn no_answer(message: impl Into<String>) -> Failure {
    Failure::new(NO_ANSWER, message)
}

/// The line to print when the class is ready; a failure otherwise.
pub(crate) fn ready(class: Class, webprobe: Option<PathBuf>) -> Result<Vec<u8>, Failure> {
    let binary = webprobe
        .or_else(|| {
            std::env::var_os(BINARY_ENV)
                .filter(|path| !path.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from("webprobe"));
    // Doctor's stderr repeats every failing check, other classes'
    // included; only the asked check is reported here.
    let output = Command::new(&binary)
        .args(["doctor", "--format", "json"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|error| no_answer(format!("{}: {error}", binary.display())))?;
    let document: Value = serde_json::from_slice(&output.stdout).map_err(|error| {
        no_answer(format!(
            "`{} doctor --format json` printed no JSON document: {error}",
            binary.display()
        ))
    })?;
    let name = class.check();
    let Some(checks) = document
        .pointer("/verdict/checks")
        .and_then(Value::as_array)
    else {
        return Err(no_answer("doctor's verdict lists no checks"));
    };
    let Some(check) = checks
        .iter()
        .find(|check| check.get("name").and_then(Value::as_str) == Some(name))
    else {
        return Err(no_answer(format!("doctor reports no check named {name}")));
    };
    let word = |field: &str| check.get(field).and_then(Value::as_str);
    let outcome = word("outcome").unwrap_or("unreadable");
    let reason = word("reason").unwrap_or("no reason given");
    if outcome == "ok" {
        return Ok(format!("{name} ok: {reason}\n").into_bytes());
    }
    let coded = word("code").map_or_else(String::new, |code| format!(" {code}"));
    Err(Failure::new(
        NOT_READY,
        format!("{name} {outcome}{coded}: {reason}"),
    ))
}
