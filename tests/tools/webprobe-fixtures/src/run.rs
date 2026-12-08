//! Running one case: a fenced scratch environment, the binary as a child
//! process, and the observations the expectation is checked against.

use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::manifest::Case;

/// The run-tree files every run directory declares.
const RECORDS: [&str; 4] = [
    "events.ndjson",
    "result.json",
    "captures.ndjson",
    "run.json",
];

/// The reserved directories every run tree holds, empty until a later
/// verb writes into them.
const RESERVED: [&str; 5] = ["shots", "captures", "downloads", "net", "logs"];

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
    fault_so: Option<&Path>,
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

    // Every case gets its own ledger; the default roots are never used.
    // Only vet may run without one: it consults no ledger at all.
    let verb = verb_of(case)?;
    let ledger = scratch.join("ledger");
    let ledger_env = match case.option("ledger") {
        None => Some(ledger.clone().into_os_string()),
        Some("unset") if verb == "vet" => None,
        Some("unset") => {
            return Err("ledger=unset would let a run use a default ledger root".to_owned());
        }
        Some("file") => {
            write(&ledger, b"not a directory\n")?;
            Some(ledger.clone().into_os_string())
        }
        Some("relative") => Some("ledger".into()),
        Some("reused") => {
            make_dir(&ledger)?;
            let line = "{\"schemaVersion\":1,\"event\":\"issue\",\
                \"id\":\"01JAZ3X8Y4ZK7Q2M9V5N6P8R0T\",\"at_ms\":1}\n";
            write(&ledger.join("issued-ids"), line.repeat(2).as_bytes())?;
            Some(ledger.clone().into_os_string())
        }
        Some(other) => {
            return Err(format!(
                "ledger={other} is not file, relative, reused or unset"
            ));
        }
    };
    let ledger_before = snapshot(&ledger)?;
    let defaults_before = default_roots();

    let stdin = stdin_bytes(case, &dir)?;
    // A `certs=1` case mints the client certificate material its
    // client-cert document names: self-signed, into the case's own
    // suite copy, never committed.
    if case.option("certs") == Some("1") {
        mint_certs(&suite.join("run").join("cert"))?;
    }
    let (mut cwd, mut args) = arguments(case, &dir)?;
    if let Some(hex) = case.option("cwd-byte") {
        cwd = byte_named(&dir, hex)?;
    }
    args.extend(extra.iter().cloned());
    let mut command = match crate::policy::unprivileged(case, binary, scratch)? {
        Some(mut command) => {
            command.args(&args);
            command
        }
        None => command_for(binary, case, &args)?,
    };
    command
        .current_dir(&cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TMPDIR", &tmp)
        .env("LANG", "C");
    if let Some(mode) = case.option("fault") {
        let so = fault_so.ok_or_else(|| format!("fault={mode} has no fault-preload library"))?;
        let mode = match mode {
            "entropy" | "clock" => mode,
            other => return Err(format!("fault={other} is not entropy or clock")),
        };
        // The interposer arm itself, and the mode it refuses with.
        command
            .env("LD_PRELOAD", so)
            .env("WEBPROBE_FIXTURES_FAULT", mode);
    }
    if let Some(value) = &ledger_env {
        command.env("WEBPROBE_LEDGER", value);
    }
    if case.option("state") != Some("unset") {
        command.env("XDG_STATE_HOME", &state).env("HOME", &home);
    }
    if let Some(level) = case.option("level-env") {
        command.env("WEBPROBE_LEVEL", level);
    }
    if let Some(manifest) = case.option("providers-env") {
        command.env("WEBPROBE_PROVIDERS", dir.join(manifest));
    }
    let arranged = if verb == "run" {
        let mut added = Vec::new();
        let arranged =
            crate::browser::arrange(case, suite, scratch, &home, &mut command, &mut added)?;
        command.args(added);
        let policy = crate::policy::arrange(case, arranged.install.as_deref())?;
        Some((arranged, policy))
    } else {
        None
    };
    crate::policy::hand_over(case, scratch)?;

    let blocker = crate::lease::blocker(case, &ledger, scratch)?;
    let start = Instant::now();
    let output = if case.option("signal").is_some() {
        crate::signal::run(command, case, &stdin, &cwd)?
    } else {
        fed(command, &stdin, binary)?
    };
    let duration = start.elapsed();
    drop(blocker);

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let mut codes: Vec<String> = stderr.lines().filter_map(diagnostic_code).collect();
    codes.extend(structured_codes(&stdout));
    codes.sort();
    codes.dedup();

    let mut environment = Vec::new();
    check_runs(case, &state, &stdin, output.exit, &mut environment);
    check_records(
        case,
        &state,
        output.exit,
        &output.stdout,
        extra,
        &mut environment,
    );
    check_ids(verb, &state, &ledger, &mut environment);
    check_ledger(verb, &ledger, &ledger_before, &mut environment)?;
    if case.option("ledger") == Some("relative") && cwd.join("ledger").exists() {
        environment.push("the relative ledger override was created under the CWD".to_owned());
    }
    for (root, existed) in REAL_LEDGER_ROOTS.iter().zip(defaults_before) {
        if !existed && Path::new(root).exists() {
            environment.push(format!("the case created the default ledger root {root}"));
        }
    }
    crate::lease::check(case, &state, &ledger, &mut environment);
    if let Some((arranged, policy)) = &arranged {
        crate::browser::check(case, arranged, &state, &mut environment);
        crate::policy::check(case, policy, &mut environment);
    }
    leftovers(suite, &tmp, &mut environment)?;
    Ok(Observed {
        exit: output.exit,
        codes,
        stdout,
        stderr,
        duration,
        environment,
    })
}

/// What a child left: its exit code (none when a signal ended it) and
/// both streams.
pub(crate) struct Output {
    pub(crate) exit: Option<i32>,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// Run the child with `stdin` fed in full and closed.
fn fed(mut command: Command, stdin: &[u8], binary: &Path) -> Result<Output, String> {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("spawn {}: {error}", binary.display()))?;
    let mut pipe = child.stdin.take().ok_or("child stdin is not piped")?;
    let fed = stdin.to_vec();
    // The binary may stop reading early (an oversized input); a broken
    // pipe is then the expected end of the feed, not a harness error.
    let feeder = thread::spawn(move || match pipe.write_all(&fed) {
        Err(error) if error.kind() != ErrorKind::BrokenPipe => Err(error.to_string()),
        _ => Ok(()),
    });
    let output = child
        .wait_with_output()
        .map_err(|error| format!("wait for {}: {error}", binary.display()))?;
    feeder
        .join()
        .map_err(|_| "the stdin feeder panicked".to_owned())?
        .map_err(|error| format!("feed stdin: {error}"))?;
    Ok(Output {
        exit: output.status.code(),
        stdout: output.stdout,
        stderr: output.stderr,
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

/// Mint a self-signed CA and client pair into `at`, the certificate
/// material a `certs=1` case's document names by host path.
fn mint_certs(at: &Path) -> Result<(), String> {
    make_dir(at)?;
    let run = |args: &[&str]| -> Result<(), String> {
        let done = std::process::Command::new("/usr/bin/openssl")
            .args(args)
            .current_dir(at)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        match done {
            Ok(status) if status.success() => Ok(()),
            other => Err(format!(
                "openssl {}: {other:?}",
                args.first().unwrap_or(&"")
            )),
        }
    };
    run(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-days",
        "1",
        "-subj",
        "/CN=webprobe-fixtures-ca",
    ])?;
    run(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "client.key",
        "-out",
        "client.csr",
        "-subj",
        "/CN=webprobe-fixtures-client",
    ])?;
    run(&[
        "x509",
        "-req",
        "-in",
        "client.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-days",
        "1",
        "-out",
        "client.pem",
    ])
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

/// The command for one binary run, wrapped when the case caps the
/// file size: a real limit on the child, with SIGXFSZ ignored so an
/// oversized write fails with EFBIG instead of killing it.
pub(crate) fn command_for(binary: &Path, case: &Case, args: &[String]) -> Result<Command, String> {
    let mut command = match case.option("fsize") {
        None => Command::new(binary),
        // A real file-size limit on the child, with SIGXFSZ ignored so
        // an oversized write fails with EFBIG instead of killing it.
        Some(blocks) => {
            let blocks: u32 = blocks
                .parse()
                .map_err(|_| format!("fsize={blocks} is not a number of 512-byte blocks"))?;
            let mut shell = Command::new("/bin/sh");
            shell
                .arg("-c")
                .arg(format!(
                    "trap '' XFSZ; ulimit -f {blocks}; exec \"$0\" \"$@\""
                ))
                .arg(binary);
            shell
        }
    };
    // A private mount namespace with the PSI tree hidden, so the vet
    // probe's read of /proc/pressure/memory genuinely fails. The
    // product never enters a namespace itself; only this harness run
    // does, and the mount cannot escape the namespace.
    if let Some(broken) = case.option("probe-broken") {
        if broken != "pressure" {
            return Err(format!("probe-broken={broken} is not pressure"));
        }
        let mut unshared = Command::new("/usr/bin/unshare");
        unshared
            .args([
                "--mount",
                "--propagation",
                "private",
                "/bin/sh",
                "-c",
                "mount -t tmpfs none /proc/pressure && exec \"$0\" \"$@\"",
            ])
            .arg(binary)
            .args(args);
        return Ok(unshared);
    }
    command.args(args);
    Ok(command)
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

/// A fresh directory in `dir` whose name ends in the raw byte `hex`,
/// which need not be valid UTF-8.
fn byte_named(dir: &Path, hex: &str) -> Result<PathBuf, String> {
    let byte =
        u8::from_str_radix(hex, 16).map_err(|_| format!("cwd-byte={hex} is not a hex byte"))?;
    let path = dir.join(OsStr::from_bytes(&[b'c', b'w', b'd', b'-', byte]));
    make_dir(&path)?;
    Ok(path)
}

/// The verb a case runs: the first word of `args=`, else `verb=`
/// (default vet).
fn verb_of(case: &Case) -> Result<&'static str, String> {
    let word = match case.option("args") {
        Some(args) => args.split_whitespace().next().unwrap_or(""),
        None => case.option("verb").unwrap_or("vet"),
    };
    match word {
        "vet" => Ok("vet"),
        "run" => Ok("run"),
        // A usage case names no verb the binary knows; it reads no
        // input, so it mints nothing and is held to vet's contract.
        _ if case.option("args").is_some() => Ok("vet"),
        other => Err(format!("verb={other} is not vet or run")),
    }
}

/// The default ledger roots; every case points the binary elsewhere or,
/// for vet, nowhere.
const REAL_LEDGER_ROOTS: [&str; 2] = ["/run/webprobe", "/tmp/webprobe"];

fn default_roots() -> [bool; 2] {
    REAL_LEDGER_ROOTS.map(|root| Path::new(root).exists())
}

/// Everything at the case's ledger path: kind and bytes of every entry,
/// in sorted order. `None` when nothing is there.
type Snapshot = Option<Vec<(PathBuf, Option<Vec<u8>>)>>;

fn snapshot(root: &Path) -> Result<Snapshot, String> {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return Ok(None);
    };
    let mut entries = Vec::new();
    let mut stack = vec![(root.to_path_buf(), meta)];
    while let Some((path, meta)) = stack.pop() {
        let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
        if meta.is_dir() {
            entries.push((rel, None));
            let listed =
                fs::read_dir(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            for entry in listed.filter_map(Result::ok) {
                let child = entry.path();
                let meta = fs::symlink_metadata(&child)
                    .map_err(|error| format!("{}: {error}", child.display()))?;
                stack.push((child, meta));
            }
        } else {
            let bytes = fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            entries.push((rel, Some(bytes)));
        }
    }
    entries.sort();
    Ok(Some(entries))
}

/// Vet consults no ledger: whatever stood at the case's ledger path,
/// nothing at all included, stands there byte for byte afterwards.
fn check_ledger(
    verb: &str,
    ledger: &Path,
    before: &Snapshot,
    problems: &mut Vec<String>,
) -> Result<(), String> {
    if verb != "vet" {
        return Ok(());
    }
    let after = snapshot(ledger)?;
    if &after != before {
        problems.push(match (before, &after) {
            (None, Some(_)) => "vet created the case's ledger".to_owned(),
            _ => "vet changed the case's ledger".to_owned(),
        });
    }
    Ok(())
}

/// The working directory and argv: `<verb> --root <root>` from the
/// root directory (`verb=` defaults to vet); `root=none` drops the
/// flag; `args=` replaces the argv and the working directory.
fn arguments(case: &Case, dir: &Path) -> Result<(PathBuf, Vec<String>), String> {
    if let Some(args) = case.option("args") {
        return Ok((
            dir.to_path_buf(),
            args.split_whitespace().map(str::to_owned).collect(),
        ));
    }
    let verb = match case.option("verb") {
        None | Some("vet") => "vet",
        Some("run") => "run",
        Some(other) => return Err(format!("verb={other} is not vet or run")),
    };
    let mut args = vec![verb.to_owned()];
    if let Some(timeout) = case.option("lease-timeout") {
        args.extend(["--lease-timeout".to_owned(), timeout.to_owned()]);
    }
    match case.option("root") {
        Some("none") => Ok((dir.to_path_buf(), args)),
        root => {
            let root = dir.join(root.unwrap_or("."));
            let root = root
                .canonicalize()
                .map_err(|error| format!("{}: {error}", root.display()))?;
            args.extend(["--root".to_owned(), root.to_string_lossy().into_owned()]);
            Ok((root, args))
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

/// Every run directory holds the reserved directories and the three
/// versioned record files, `unpersisted=` ones excepted; a trace-level
/// ndjson or json stream equals its record file byte for byte.
fn check_records(
    case: &Case,
    state: &Path,
    exit: Option<i32>,
    stdout: &[u8],
    extra: &[String],
    problems: &mut Vec<String>,
) {
    let runs = state.join("webprobe").join("runs");
    let Ok(entries) = fs::read_dir(&runs) else {
        return;
    };
    let unpersisted: Vec<&str> = case
        .option("unpersisted")
        .map_or_else(Vec::new, |list| list.split(',').collect());
    let at_trace = |format: &str| {
        extra.windows(2).any(|pair| pair == ["--format", format])
            && extra.windows(2).any(|pair| pair == ["--level", "trace"])
    };
    for dir in entries.filter_map(Result::ok).map(|entry| entry.path()) {
        for name in RESERVED {
            if !dir.join(name).is_dir() {
                problems.push(format!("run tree lacks the reserved {name}/ directory"));
            }
        }
        for name in RECORDS {
            let path = dir.join(name);
            if unpersisted.contains(&name) {
                if path.exists() {
                    problems.push(format!(
                        "{name} exists but the case declares it unpersisted"
                    ));
                }
                continue;
            }
            let bytes = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) => {
                    problems.push(format!("run tree {name}: {error}"));
                    continue;
                }
            };
            if let Err(why) = versioned(name, &bytes) {
                problems.push(format!("run tree {name}: {why}"));
            }
            let compared = match name {
                "events.ndjson" => at_trace("ndjson"),
                "result.json" => at_trace("json"),
                _ => false,
            };
            if compared && bytes != stdout {
                problems.push(format!(
                    "run tree {name} ({} bytes) differs from the stream at trace ({} bytes)",
                    bytes.len(),
                    stdout.len()
                ));
            }
            if name == "run.json" {
                run_record(case, &bytes, exit, &unpersisted, problems);
            }
        }
    }
}

/// Each JSON document, and every ndjson line, opens with
/// `schemaVersion` 1.
fn versioned(name: &str, bytes: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    let documents: Vec<&str> = if name.ends_with(".ndjson") {
        text.lines().collect()
    } else {
        vec![text]
    };
    // A run that captured nothing leaves an empty `captures.ndjson`.
    if documents.is_empty() && name != "captures.ndjson" {
        return Err("empty".to_owned());
    }
    for document in documents {
        let value: serde_json::Value =
            serde_json::from_str(document).map_err(|error| format!("not JSON: {error}"))?;
        if value
            .get("schemaVersion")
            .and_then(serde_json::Value::as_u64)
            != Some(1)
        {
            return Err("lacks schemaVersion 1".to_owned());
        }
    }
    Ok(())
}

/// `run.json` reports the process's exit and lists what did not land;
/// `run-json=` pins a substring of it.
fn run_record(
    case: &Case,
    bytes: &[u8],
    exit: Option<i32>,
    unpersisted: &[&str],
    problems: &mut Vec<String>,
) {
    let Ok(record) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return;
    };
    let recorded = record.get("exit_code").and_then(serde_json::Value::as_i64);
    if recorded != exit.map(i64::from) {
        problems.push(format!(
            "run.json exit_code {recorded:?}, process exit {exit:?}"
        ));
    }
    // A final record carries its wall-clock finish, at or after the
    // start its run id encodes.
    if recorded.is_some() {
        let start = record
            .get("runid")
            .and_then(serde_json::Value::as_str)
            .and_then(|id| id.parse::<webprobe_lease::Ulid>().ok())
            .map(webprobe_lease::Ulid::unix_ms);
        match (
            record
                .get("finished_at_ms")
                .and_then(serde_json::Value::as_u64),
            start,
        ) {
            (Some(finish), Some(start)) if finish >= start => {}
            (finish, start) => problems.push(format!(
                "run.json finished_at_ms {finish:?} is not at or after the start {start:?}"
            )),
        }
    }
    let listed: Vec<&str> = record
        .get("unpersisted")
        .and_then(serde_json::Value::as_array)
        .map(|list| list.iter().filter_map(serde_json::Value::as_str).collect())
        .unwrap_or_default();
    if listed != unpersisted {
        problems.push(format!(
            "run.json lists unpersisted {listed:?} (expected {unpersisted:?})"
        ));
    }
    // `run-field=PATH=VALUE` pins one field of `run.json`; PATH is dotted
    // (`meters.net.requests`). VALUE is the field's JSON spelling
    // (`null`, `true`, `7`), `~PREFIX` for a string that starts with
    // PREFIX, or `%PCT:N` for a number within PCT percent of N.
    for key in [
        "run-field",
        "run-field-also",
        "run-field-more",
        "run-field-last",
    ] {
        let Some(spec) = case.option(key) else {
            continue;
        };
        let Some((name, want)) = spec.split_once('=') else {
            problems.push(format!("{key} {spec:?} is not PATH=VALUE"));
            continue;
        };
        let field = dotted(&record, name);
        let holds = match (want.strip_prefix('~'), want.strip_prefix('%'), field) {
            (Some(prefix), _, Some(serde_json::Value::String(text))) => text.starts_with(prefix),
            (Some(_), _, _) => false,
            (None, Some(tolerance), Some(value)) => within(tolerance, value),
            (None, Some(_), None) => false,
            (None, None, Some(value)) => {
                serde_json::from_str::<serde_json::Value>(want).is_ok_and(|want| want == *value)
            }
            (None, None, None) => false,
        };
        if !holds {
            problems.push(format!(
                "run.json {name} is {} (expected {want})",
                field.map_or("absent".to_owned(), ToString::to_string)
            ));
        }
    }
    // `run-product=A=B*C` pins a number to the exact product of two
    // others, all by dotted path: the charge is the reservation times
    // the wall time.
    if let Some(spec) = case.option("run-product") {
        let numbers = spec.split_once('=').and_then(|(sum, product)| {
            let (left, right) = product.split_once('*')?;
            let number = |path: &str| dotted(&record, path).and_then(serde_json::Value::as_u64);
            Some((number(sum)?, number(left)?.checked_mul(number(right)?)?))
        });
        match numbers {
            Some((sum, product)) if sum == product => {}
            Some((sum, product)) => {
                problems.push(format!("run.json {spec}: {sum} is not {product}"));
            }
            None => problems.push(format!("run-product {spec:?} names a missing number")),
        }
    }
    for key in ["run-json", "run-json-also"] {
        if let Some(needle) = case.option(key)
            && !String::from_utf8_lossy(bytes).contains(needle)
        {
            problems.push(format!("run.json lacks {needle:?}"));
        }
    }
}

/// Crockford base32 as a ULID spells it, upper case only.
const ULID_DIGITS: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Every run directory is named by a canonical ULID and its `run.json`
/// carries the same id. A run's id was issued exactly once by the
/// case's ledger; a vet's id was minted without one and is absent from
/// it.
fn check_ids(verb: &str, state: &Path, ledger: &Path, problems: &mut Vec<String>) {
    let runs = state.join("webprobe").join("runs");
    let Ok(entries) = fs::read_dir(&runs) else {
        return;
    };
    let issued = fs::read_to_string(ledger.join("issued-ids")).unwrap_or_default();
    for dir in entries.filter_map(Result::ok).map(|entry| entry.path()) {
        let name = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let canonical = name.len() == 26
            && name.bytes().all(|b| ULID_DIGITS.contains(&b))
            && name.as_bytes()[0] <= b'7';
        if !canonical {
            problems.push(format!("run directory {name:?} is not a canonical ULID"));
            continue;
        }
        let line = format!("\"event\":\"issue\",\"id\":\"{name}\"");
        let times = issued.lines().filter(|l| l.contains(&line)).count();
        if verb == "run" && times != 1 {
            problems.push(format!("run id {name} was not issued once by the ledger"));
        }
        if verb == "vet" && issued.contains(&name) {
            problems.push(format!("vet id {name} appears in the ledger"));
        }
        if let Ok(bytes) = fs::read(dir.join("run.json"))
            && let Ok(record) = serde_json::from_slice::<serde_json::Value>(&bytes)
            && record.get("runid").and_then(serde_json::Value::as_str) != Some(name.as_str())
        {
            problems.push(format!("run.json runid differs from the directory {name}"));
        }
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

/// The value at a dotted path of a JSON document.
fn dotted<'a>(root: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    path.split('.').try_fold(root, |at, key| match at {
        serde_json::Value::Array(items) => key.parse::<usize>().ok().and_then(|n| items.get(n)),
        _ => at.get(key),
    })
}

/// Whether `value` is within `PCT:N`'s percent of N.
fn within(spec: &str, value: &serde_json::Value) -> bool {
    let Some((percent, centre)) = spec.split_once(':') else {
        return false;
    };
    let (Ok(percent), Ok(centre), Some(value)) = (
        percent.parse::<f64>(),
        centre.parse::<f64>(),
        value.as_f64(),
    ) else {
        return false;
    };
    (value - centre).abs() <= centre * percent / 100.0
}
