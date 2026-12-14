//! The command line's own cases, against the built binary: the flags
//! exist as documented, and the hidden one is not in the help listing.
//! No browser is launched: each case ends at usage or at vet.

use std::path::Path;
use std::process::Command;

use crate::Problems;

/// Run the binary with `args` and, when `key` is `Some`,
/// `CAPSOLVER_API_KEY` set to it; stdin is at end of file.
fn run(binary: &Path, args: &[&str], key: Option<&str>) -> (Option<i32>, String, String) {
    let mut command = Command::new(binary);
    command
        .args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for name in ["PATH", "HOME", "TMPDIR", "LANG"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    if let Some(key) = key {
        command.env(webprobe_solver::KEY_ENV, key);
    }
    match command.output() {
        Ok(output) => (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ),
        Err(error) => (None, String::new(), error.to_string()),
    }
}

/// The help of both verbs lists `--max-solves` and not
/// `--declared-automation`: the flag is documented in the decision
/// register and the command-line reference, not in the help.
pub fn help_hides_declared_automation(binary: &Path) -> Problems {
    let mut problems = Vec::new();
    for verb in ["run", "session"] {
        let (code, out, err) = run(binary, &[verb, "--help"], None);
        crate::require(
            &mut problems,
            code == Some(0),
            &format!("{verb} --help exits 0"),
        );
        crate::require(
            &mut problems,
            out.contains("--max-solves <N>") && out.contains("0 sends"),
            &format!("{verb} --help lists --max-solves and says what 0 sends"),
        );
        crate::require(
            &mut problems,
            !out.contains("--declared-automation") && !err.contains("--declared-automation"),
            &format!("{verb} --help does not list --declared-automation"),
        );
    }
    problems
}

/// The name the flag carried before `--declared-automation`, assembled
/// from its parts so that it is written nowhere whole.
fn retired_flag() -> String {
    ["--respect", "blocks"].join("-")
}

/// The flag's earlier name is no argument: both verbs refuse it as an
/// unknown argument, and it is no alias.
pub fn retired_flag_is_unknown(binary: &Path) -> Problems {
    let mut problems = Vec::new();
    let retired = retired_flag();
    for verb in ["run", "session"] {
        let (code, out, err) = run(binary, &[verb, &retired], None);
        crate::require(
            &mut problems,
            code == Some(6),
            &format!("{verb} with the flag's earlier name is usage, exit 6"),
        );
        crate::require(
            &mut problems,
            err.contains(&retired) && !out.contains(&retired),
            &format!("{verb} names the earlier name as the argument it refused"),
        );
    }
    problems
}

/// A key too short to be one is a usage error naming the variable and
/// never the value.
pub fn short_key_is_usage(binary: &Path) -> Problems {
    let mut problems = Vec::new();
    let (code, _, err) = run(binary, &["run"], Some("ab"));
    crate::require(
        &mut problems,
        code == Some(6),
        "a short key is usage, exit 6",
    );
    crate::require(
        &mut problems,
        err.contains(&format!(
            "{} holds fewer than 4 bytes",
            webprobe_solver::KEY_ENV
        )),
        "the message names the variable",
    );
    problems
}

/// Under `--declared-automation` no key is read at all: the same short
/// key is no usage error, and nothing about the variable is printed.
pub fn declared_automation_reads_no_key(binary: &Path) -> Problems {
    let mut problems = Vec::new();
    let (code, _, err) = run(binary, &["run", "--declared-automation"], Some("ab"));
    crate::require(
        &mut problems,
        code.is_some_and(|code| code != 6),
        "the flag is an argument of the verb, and the empty document is refused, not usage",
    );
    crate::require(
        &mut problems,
        !err.contains(webprobe_solver::KEY_ENV),
        "the flag means the key is never read",
    );
    problems
}

/// `--max-solves` takes a whole number.
pub fn max_solves_takes_a_number(binary: &Path) -> Problems {
    let mut problems = Vec::new();
    let (code, _, err) = run(binary, &["run", "--max-solves", "many"], None);
    crate::require(&mut problems, code == Some(6), "a word is usage, exit 6");
    crate::require(
        &mut problems,
        err.contains("--max-solves"),
        "the message names the flag",
    );
    problems
}
