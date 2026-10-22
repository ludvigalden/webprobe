//! Running one case: a fenced scratch environment, the binary as a child
//! process, and the observations the expectation is checked against.

use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::manifest::Case;

/// What one run of the binary did.
pub(crate) struct Observed {
    pub(crate) exit: Option<i32>,
    pub(crate) codes: Vec<String>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) duration: Duration,
    /// Problems found in the environment after the run.
    pub(crate) environment: Vec<String>,
}

/// Run `case` against `binary`, with the suite copied to `suite` and a
/// fresh `scratch` directory for this case alone. `extra` is appended
/// to the case's argv.
pub(crate) fn run(
    binary: &Path,
    suite: &Path,
    case: &Case,
    scratch: &Path,
    extra: &[String],
) -> Result<Observed, String> {
    let dir = suite.join(&case.category);
    let state = scratch.join("state");
    let home = scratch.join("home");
    let tmp = scratch.join("tmp");
    for path in [&home, &tmp] {
        make_dir(path)?;
    }
    match case.option("state") {
        None | Some("unset") => make_dir(&state)?,
        Some("file") => write(&state, b"not a directory\n")?,
        Some("runs-file") => {
            make_dir(&state.join("webprobe"))?;
            write(&state.join("webprobe").join("runs"), b"not a directory\n")?;
        }
        Some(other) => return Err(format!("state={other} is not file, runs-file or unset")),
    }

    let stdin = stdin_bytes(case, &dir)?;
    let (cwd, mut args) = arguments(case, &dir)?;
    args.extend(extra.iter().cloned());
    let mut command = Command::new(binary);
    command
        .args(&args)
        .current_dir(&cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", &tmp)
        .env("LANG", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if case.option("state") != Some("unset") {
        command.env("XDG_STATE_HOME", &state).env("HOME", &home);
    }
    if let Some(level) = case.option("level-env") {
        command.env("WEBPROBE_LEVEL", level);
    }

    let start = Instant::now();
    let mut child = command
        .spawn()
        .map_err(|error| format!("spawn {}: {error}", binary.display()))?;
    let mut pipe = child.stdin.take().ok_or("child stdin is not piped")?;
    let fed = stdin.clone();
    // The binary may stop reading early (an oversized input); a broken
    // pipe is then the expected end of the feed, not a harness error.
    let feeder = thread::spawn(move || match pipe.write_all(&fed) {
        Err(error) if error.kind() != ErrorKind::BrokenPipe => Err(error.to_string()),
        _ => Ok(()),
    });
    let output = child
        .wait_with_output()
        .map_err(|error| format!("wait for {}: {error}", binary.display()))?;
    let duration = start.elapsed();
    feeder
        .join()
        .map_err(|_| "the stdin feeder panicked".to_owned())?
        .map_err(|error| format!("feed stdin: {error}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let mut codes: Vec<String> = stderr.lines().filter_map(diagnostic_code).collect();
    codes.extend(structured_codes(&stdout));
    codes.sort();
    codes.dedup();

    let mut environment = Vec::new();
    check_runs(case, &state, &stdin, output.status.code(), &mut environment);
    leftovers(suite, &tmp, &mut environment)?;
    Ok(Observed {
        exit: output.status.code(),
        codes,
        stdout,
        stderr,
        duration,
        environment,
    })
}

/// Copy the suite tree into `to`, keeping symlinks as symlinks, so the
/// binary's read copy never lands in the committed tree.
pub(crate) fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    make_dir(to)?;
    let entries = fs::read_dir(from).map_err(|error| format!("{}: {error}", from.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", from.display()))?;
        let source = entry.path();
        let target = to.join(entry.file_name());
        let kind = entry
            .file_type()
            .map_err(|error| format!("{}: {error}", source.display()))?;
        if kind.is_symlink() {
            let link =
                fs::read_link(&source).map_err(|error| format!("{}: {error}", source.display()))?;
            symlink(&link, &target).map_err(|error| format!("{}: {error}", target.display()))?;
        } else if kind.is_dir() {
            copy_tree(&source, &target)?;
        } else {
            fs::copy(&source, &target).map_err(|error| format!("{}: {error}", target.display()))?;
        }
    }
    Ok(())
}

pub(crate) fn make_dir(path: &Path) -> Result<(), String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| format!("{}: {error}", path.display()))
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|error| format!("{}: {error}", path.display()))
}

/// The document's bytes, padded with newlines to `stdin-size=` if given.
fn stdin_bytes(case: &Case, dir: &Path) -> Result<Vec<u8>, String> {
    let doc = dir.join(case.option("doc").unwrap_or(&case.id));
    let mut bytes = fs::read(&doc).map_err(|error| format!("{}: {error}", doc.display()))?;
    if let Some(size) = case.option("stdin-size") {
        let size: usize = size
            .parse()
            .map_err(|_| format!("stdin-size={size} is not a number"))?;
        if size < bytes.len() {
            return Err(format!("stdin-size={size} is smaller than the document"));
        }
        bytes.resize(size, b'\n');
    }
    Ok(bytes)
}

/// The working directory and argv: `vet --root <root>` from the root
/// directory by default; `root=none` drops the flag; `args=` replaces
/// the argv and runs from the manifest's directory.
fn arguments(case: &Case, dir: &Path) -> Result<(PathBuf, Vec<String>), String> {
    if let Some(args) = case.option("args") {
        return Ok((
            dir.to_path_buf(),
            args.split_whitespace().map(str::to_owned).collect(),
        ));
    }
    match case.option("root") {
        Some("none") => Ok((dir.to_path_buf(), vec!["vet".to_owned()])),
        root => {
            let root = dir.join(root.unwrap_or("."));
            let root = root
                .canonicalize()
                .map_err(|error| format!("{}: {error}", root.display()))?;
            let flag = root.to_string_lossy().into_owned();
            Ok((root, vec!["vet".to_owned(), "--root".to_owned(), flag]))
        }
    }
}

/// The codes of refusal step events in a structured stdout: one JSON
/// object per line, or one document whose `events` list holds them.
/// Text output yields none.
fn structured_codes(stdout: &str) -> Vec<String> {
    let mut objects = Vec::new();
    for line in stdout.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        match value.get("events").and_then(serde_json::Value::as_array) {
            Some(events) => objects.extend(events.iter().cloned()),
            None => objects.push(value),
        }
    }
    objects
        .iter()
        .filter(|event| event.get("type").and_then(serde_json::Value::as_str) == Some("step"))
        .filter_map(|event| event.get("code").and_then(serde_json::Value::as_str))
        .map(str::to_owned)
        .collect()
}

/// `<path>:<line>:<col>: <CODE> …` → `CODE`.
fn diagnostic_code(line: &str) -> Option<String> {
    let (location, rest) = line.split_once(": ")?;
    let mut tail = location.rsplitn(3, ':');
    let column = tail.next()?;
    let row = tail.next()?;
    if column.parse::<u32>().is_err() || row.parse::<u32>().is_err() {
        return None;
    }
    let code = rest.split_whitespace().next()?;
    let valid = !code.is_empty() && code.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    valid.then(|| code.to_owned())
}

/// Persistence invariants: an accepted or refused document was persisted
/// verbatim in exactly one run directory; `runs=` pins the count where
/// the run stops before or at persistence.
fn check_runs(
    case: &Case,
    state: &Path,
    stdin: &[u8],
    exit: Option<i32>,
    problems: &mut Vec<String>,
) {
    let runs = state.join("webprobe").join("runs");
    let dirs: Vec<PathBuf> = match fs::read_dir(&runs) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .collect(),
        Err(_) => Vec::new(),
    };
    if let Some(expected) = case.option("runs") {
        if expected.parse::<usize>().ok() != Some(dirs.len()) {
            problems.push(format!(
                "expected {expected} run directories, found {}",
                dirs.len()
            ));
        }
        return;
    }
    if !matches!(exit, Some(0 | 2)) {
        return;
    }
    let [dir] = dirs.as_slice() else {
        problems.push(format!("expected one run directory, found {}", dirs.len()));
        return;
    };
    match fs::read(dir.join("input.kdl")) {
        Ok(persisted) if persisted == stdin => {}
        Ok(persisted) => problems.push(format!(
            "input.kdl ({} bytes, sha256 {}) differs from stdin ({} bytes, sha256 {})",
            persisted.len(),
            sha256(&persisted),
            stdin.len(),
            sha256(stdin)
        )),
        Err(error) => problems.push(format!("input.kdl: {error}")),
    }
}

/// Nothing the binary stages may outlive the run: no read copy in the
/// suite copy and nothing in the private temporary directory.
fn leftovers(suite: &Path, tmp: &Path, problems: &mut Vec<String>) -> Result<(), String> {
    let mut stack = vec![suite.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|error| format!("{}: {error}", dir.display()))?;
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name();
            let kind = entry.file_type().map_err(|error| error.to_string())?;
            if name.to_string_lossy().starts_with(".webprobe-input-") {
                problems.push(format!("read copy left behind: {}", entry.path().display()));
            } else if kind.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    let staged = fs::read_dir(tmp)
        .map_err(|error| format!("{}: {error}", tmp.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    if !staged.is_empty() {
        problems.push(format!(
            "temporary files left behind: {}",
            staged.join(", ")
        ));
    }
    Ok(())
}
