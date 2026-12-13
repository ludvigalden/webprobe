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

    let mut stdin = stdin_bytes(case, &dir)?;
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
    // `server=FILE`: the case's FILE, a stub server, is started on a
    // loopback port of this harness's choosing and its origin is bound
    // for the document as `--set origin=…`. It is stopped when this
    // run returns, whatever the verdict.
    let server = match case.option("server") {
        Some(file) => Some(stub_server(&dir.join(file), &tmp)?),
        None => None,
    };
    if let Some(server) = &server {
        if verb == "session" {
            // A session takes no `--set`: the origin reaches its command
            // stream where the stream writes `{origin}`.
            let text = String::from_utf8(std::mem::take(&mut stdin))
                .map_err(|_| "a session stream over a server must be UTF-8 text".to_owned())?;
            stdin = text.replace("{origin}", &server.origin).into_bytes();
        } else {
            // A document that declares no `origin` is given none: a `--set`
            // a document does not declare is a usage error.
            let document = String::from_utf8_lossy(&stdin);
            if document.contains("param origin ") {
                args.push("--set".to_owned());
                args.push(format!("origin={}", server.origin));
            }
            // A document that declares a `site` param gets the same port
            // under a name whose subdomains also resolve to loopback, for
            // a redirect to a subdomain of the named host.
            if document.contains("param site ") {
                let port = server.origin.rsplit(':').next().unwrap_or_default();
                args.push("--set".to_owned());
                args.push(format!("site=http://site.localhost:{port}"));
            }
        }
    }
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
    if let Some(pair) = case.option("env") {
        let (name, value) = pair.split_once('=').ok_or("env= wants NAME=VALUE")?;
        command.env(name, value);
    }
    // `env-file=NAME=REL`: as `env=`, with the value read from the
    // case's REL, for a value too long or not text enough to write in
    // a manifest row.
    if let Some(pair) = case.option("env-file") {
        let (name, rel) = pair.split_once('=').ok_or("env-file= wants NAME=REL")?;
        let value = fs::read(dir.join(rel)).map_err(|error| format!("{rel}: {error}"))?;
        #[cfg(unix)]
        let value = {
            use std::os::unix::ffi::OsStringExt as _;
            std::ffi::OsString::from_vec(value)
        };
        #[cfg(not(unix))]
        let value = String::from_utf8(value).map_err(|_| format!("{rel}: not UTF-8"))?;
        command.env(name, value);
    }
    if let Some(manifest) = case.option("providers-env") {
        command.env("WEBPROBE_PROVIDERS", dir.join(manifest));
    }
    let arranged = if verb == "run" || verb == "session" {
        let mut added = Vec::new();
        let arranged =
            crate::browser::arrange(case, suite, scratch, &home, &mut command, &mut added)?;
        command.args(added);
        let policy = crate::policy::arrange(case, arranged.install.as_deref())?;
        Some((arranged, policy))
    } else {
        None
    };
    // `path=DIR`: the case's directory DIR, relative to the case's, is
    // put first on the binary's PATH, ahead of whatever a browser shape
    // put there. A stand-in program lives in it that only PATH can
    // name, such as an `op` for a `secret "op://…"` step.
    if let Some(first) = case.option("path") {
        let current = command
            .get_envs()
            .find(|(name, _)| *name == std::ffi::OsStr::new("PATH"))
            .and_then(|(_, value)| value.map(|value| value.to_owned()))
            .unwrap_or_else(|| "/usr/bin:/bin".into());
        let joined = std::env::join_paths(
            std::iter::once(dir.join(first)).chain(std::env::split_paths(&current)),
        )
        .map_err(|error| format!("path={first}: {error}"))?;
        command.env("PATH", joined);
    }
    crate::policy::hand_over(case, scratch)?;

    // `root-unchanged=DIR`: the tree under DIR (relative to the case's
    // directory) must come out of the run exactly as it went in.
    let guarded = match case.option("root-unchanged") {
        Some(path) => {
            let root = dir.join(path);
            Some((tree_state(&root)?, root))
        }
        None => None,
    };
    let blocker = crate::lease::blocker(case, &ledger, scratch)?;
    let start = Instant::now();
    let output = if case.option("signal").is_some() {
        crate::signal::run(command, case, &stdin, &state)?
    } else {
        let hold = match case.option("stdin") {
            None => false,
            Some("hold") => true,
            Some(other) => return Err(format!("stdin={other} is not hold")),
        };
        fed(command, &stdin, binary, hold)?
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
    if verb == "session" {
        session_check(
            case,
            &dir,
            &state,
            &output.stdout,
            &output.stderr,
            &mut environment,
        );
        session_status_after(case, binary, &ledger, &mut environment);
    }
    if let Some((before, root)) = &guarded {
        let after = tree_state(root)?;
        for line in tree_differences(before, &after) {
            environment.push(format!("{} changed by the run: {line}", root.display()));
        }
    }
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
    // `jar=PATH`: the jar the run saved under its root is a jar the
    // committed schema accepts, and the artifact record names its digest.
    if let Some(path) = case.option("jar") {
        let wants_urls = case.option("jar-urls") != Some("none");
        let results = fs::read_dir(state.join("webprobe").join("runs"))
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|entry| fs::read_to_string(entry.path().join("result.json")).ok())
            .collect::<String>();
        environment.extend(crate::jar::written(&dir.join(path), &results, wants_urls));
    }
    // `secret-absent=TEXT`: the text (a fixture's stand-in credential)
    // reached neither stream, nor any file of the run's state tree.
    if let Some(secret) = case.option("secret-absent") {
        let mut leaks = Vec::new();
        secret_absent(secret, &output.stdout, &output.stderr, &state, &mut leaks);
        environment.extend(leaks);
    }
    // `file-has=REL~TEXT`: the case's REL holds TEXT (`%20` is a
    // space) — a stand-in's own request record, so a case whose
    // stand-in was never asked cannot pass.
    // `file-has=REL~TEXT`: the case's REL holds TEXT (`%20` is a
    // space) — a stand-in's own request record, so a case whose
    // stand-in was never asked cannot pass. Several, comma-separated,
    // must each hold.
    if let Some(specs) = case.option("file-has") {
        for spec in specs.split(',') {
            match spec.split_once('~') {
                Some((rel, text)) => {
                    let text = text.replace("%20", " ");
                    match fs::read_to_string(dir.join(rel)) {
                        Ok(held) if held.contains(&text) => {}
                        Ok(_) => environment.push(format!("{rel} lacks {text:?}")),
                        Err(error) => environment.push(format!("{rel}: {error}")),
                    }
                }
                None => environment.push(format!("file-has {spec:?} is not REL~TEXT")),
            }
        }
    }
    // `file-at-most=REL~PREFIX~N`: the number that follows PREFIX in the
    // case's REL's first line holding it is at most N. A bound a
    // stand-in measures itself, from its own start to the signal it took,
    // holds under any host load: the run's own start-up is not in it.
    if let Some(spec) = case.option("file-at-most") {
        let parsed = spec.split_once('~').and_then(|(rel, rest)| {
            rest.rsplit_once('~')
                .map(|(prefix, bound)| (rel, prefix.replace("%20", " "), bound))
        });
        match parsed {
            Some((_, _, bound)) if bound.parse::<u128>().is_err() => {
                environment.push(format!("file-at-most {spec:?} names no number"));
            }
            Some((rel, prefix, bound)) => {
                let bound = bound.parse::<u128>().unwrap_or_default();
                let found = fs::read_to_string(dir.join(rel)).ok().and_then(|held| {
                    held.lines().find_map(|line| {
                        line.find(&prefix).and_then(|at| {
                            line[at + prefix.len()..]
                                .trim()
                                .split(|c: char| !c.is_ascii_digit())
                                .next()
                                .and_then(|number| number.parse::<u128>().ok())
                        })
                    })
                });
                match found {
                    Some(number) if number <= bound => {}
                    Some(number) => {
                        environment.push(format!("{rel} says {prefix}{number}, at most {bound}"))
                    }
                    None => environment.push(format!("{rel} says no number after {prefix:?}")),
                }
            }
            None => environment.push(format!("file-at-most {spec:?} is not REL~PREFIX~N")),
        }
    }
    tree_checks(case, &dir, &state, &stdout, &stderr, &mut environment);
    pid_gone(case, &dir, &mut environment);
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

/// How long a `stdin=hold` case may run before the harness kills it: the
/// session under test must end itself well inside this.
const HOLD_LIMIT: Duration = Duration::from_secs(60);

/// Run the child with `stdin` fed in full and closed, or, with `hold`,
/// fed in full and kept open until the child exits, so the binary sees
/// no end of input and must end by itself (killed past [`HOLD_LIMIT`]).
fn fed(mut command: Command, stdin: &[u8], binary: &Path, hold: bool) -> Result<Output, String> {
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
    let feeder = thread::spawn(move || {
        let written = match pipe.write_all(&fed) {
            Err(error) if error.kind() != ErrorKind::BrokenPipe => Err(error.to_string()),
            _ => Ok(()),
        };
        written.map(|()| hold.then_some(pipe))
    });
    // A held stdin outlives the child only up to the limit: past it the
    // child is killed, and its exit says so.
    let pid = child.id();
    let (done, finished) = std::sync::mpsc::channel::<()>();
    let killer = hold.then(|| {
        thread::spawn(move || {
            if finished.recv_timeout(HOLD_LIMIT).is_err() {
                let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
            }
        })
    });
    let output = child
        .wait_with_output()
        .map_err(|error| format!("wait for {}: {error}", binary.display()))?;
    let _ = done.send(());
    if let Some(killer) = killer {
        let _ = killer.join();
    }
    let held = feeder
        .join()
        .map_err(|_| "the stdin feeder panicked".to_owned())?
        .map_err(|error| format!("feed stdin: {error}"))?;
    drop(held);
    Ok(Output {
        exit: output.status.code(),
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

/// Copy the suite tree into `to`, keeping symlinks as symlinks, so the
/// binary's own writes never land in the committed tree.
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
/// oversized write fails with EFBIG instead of killing it — or when the
/// case starts the binary with a blocked signal mask.
pub(crate) fn command_for(binary: &Path, case: &Case, args: &[String]) -> Result<Command, String> {
    let mut command = match (case.option("fsize"), case.option("blocked-mask")) {
        (None, None) => Command::new(binary),
        // A real file-size limit on the child, with SIGXFSZ ignored so
        // an oversized write fails with EFBIG instead of killing it.
        (Some(blocks), None) => {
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
        // `blocked-mask=yes`: the binary itself starts with every signal
        // it can block blocked, as a wrapper of the caller's can leave
        // it. The mask survives exec, so the case shows what the binary
        // hands its own children on top of what it blocks itself.
        (None, Some("yes")) => {
            let mut blocked = Command::new("/usr/bin/python3");
            blocked.args(["-c", BLOCKED_MASK]).arg(binary);
            blocked.args(args);
            return Ok(blocked);
        }
        (None, Some(other)) => return Err(format!("blocked-mask={other} is not yes")),
        (Some(_), Some(_)) => {
            return Err(
                "blocked-mask= and fsize= do not combine: each wraps the binary".to_owned(),
            );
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

/// What a `blocked-mask=yes` case's wrapper runs before it execs the
/// binary: every signal a thread may block is blocked on its one
/// thread, and the mask is what the binary inherits.
const BLOCKED_MASK: &str = "import os, signal, sys\n\
     signal.pthread_sigmask(signal.SIG_BLOCK, range(1, 32))\n\
     os.execv(sys.argv[1], sys.argv[1:])\n";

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
        "session" => Ok("session"),
        // A usage case names no verb the binary knows; it reads no
        // input, so it mints nothing and is held to vet's contract.
        _ if case.option("args").is_some() => Ok("vet"),
        other => Err(format!("verb={other} is not vet, run or session")),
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

/// One entry of a tree's state: its kind, mode, size, content digest and
/// modification time, so a rewrite with the same bytes still shows.
type TreeState = std::collections::BTreeMap<PathBuf, String>;

/// Every path under `root`, root included, with its kind, mode, size,
/// sha256 and mtime in nanoseconds (a symlink: its target). Directories carry
/// their mtime too, so an entry added and removed again shows.
fn tree_state(root: &Path) -> Result<TreeState, String> {
    use std::os::unix::fs::MetadataExt;
    let mut state = TreeState::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta =
            fs::symlink_metadata(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
        let mtime = format!("{}.{:09}", meta.mtime(), meta.mtime_nsec());
        let line = if meta.is_dir() {
            let listed =
                fs::read_dir(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            for entry in listed.filter_map(Result::ok) {
                stack.push(entry.path());
            }
            format!("dir mode={:o} mtime={mtime}", meta.mode() & 0o7777)
        } else if meta.file_type().is_symlink() {
            let target =
                fs::read_link(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            format!("link -> {}", target.display())
        } else {
            let bytes = fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            format!(
                "file size={} sha256={} mtime={mtime}",
                bytes.len(),
                sha256(&bytes)
            )
        };
        state.insert(rel, line);
    }
    Ok(state)
}

fn tree_differences(before: &TreeState, after: &TreeState) -> Vec<String> {
    let mut out = Vec::new();
    for (path, was) in before {
        match after.get(path) {
            None => out.push(format!("removed {}", path.display())),
            Some(now) if now != was => {
                out.push(format!("{}: {was} became {now}", path.display()));
            }
            Some(_) => {}
        }
    }
    for path in after.keys().filter(|path| !before.contains_key(*path)) {
        out.push(format!("added {}", path.display()));
    }
    out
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
        Some("session") => "session",
        Some(other) => return Err(format!("verb={other} is not vet, run or session")),
    };
    let mut args = vec![verb.to_owned()];
    if let Some(timeout) = case.option("lease-timeout") {
        args.extend(["--lease-timeout".to_owned(), timeout.to_owned()]);
    }
    // A session takes its root from `init`, else its working directory:
    // the case's directory, so its segments resolve there.
    if verb == "session" {
        return Ok((dir.to_path_buf(), args));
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
            if name == "result.json"
                && let Ok(record) = serde_json::from_slice::<serde_json::Value>(&bytes)
            {
                pinned(
                    case,
                    &record,
                    "result.json",
                    &["result-field", "result-field-also"],
                    problems,
                );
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
    // `run-field=PATH=VALUE` pins one field of `run.json`; see `pinned`.
    pinned(
        case,
        &record,
        "run.json",
        &[
            "run-field",
            "run-field-also",
            "run-field-more",
            "run-field-last",
        ],
        problems,
    );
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

/// `KEY=PATH=VALUE` options pin fields of one record: PATH is dotted
/// (`meters.net.requests`), VALUE is the field's JSON spelling (`null`,
/// `true`, `7`), `~PREFIX` for a string that starts with PREFIX, `%PCT:N`
/// for a number within PCT percent of N, or `<N` for a number under N:
/// a one-sided bound, for a measure with a floor that holds by
/// construction and a ceiling that is the claim.
fn pinned(
    case: &Case,
    record: &serde_json::Value,
    file: &str,
    keys: &[&str],
    problems: &mut Vec<String>,
) {
    for key in keys {
        let Some(spec) = case.option(key) else {
            continue;
        };
        let Some((name, want)) = spec.split_once('=') else {
            problems.push(format!("{key} {spec:?} is not PATH=VALUE"));
            continue;
        };
        let field = dotted(record, name);
        let holds = match (want.strip_prefix('~'), want.strip_prefix('%'), field) {
            (Some(prefix), _, Some(serde_json::Value::String(text))) => text.starts_with(prefix),
            (Some(_), _, _) => false,
            (None, Some(tolerance), Some(value)) => within(tolerance, value),
            (None, Some(_), None) => false,
            (None, None, Some(value)) if want.starts_with('<') => want[1..]
                .parse::<f64>()
                .ok()
                .zip(value.as_f64())
                .is_some_and(|(bound, number)| number < bound),
            (None, None, Some(value)) => {
                serde_json::from_str::<serde_json::Value>(want).is_ok_and(|want| want == *value)
            }
            (None, None, None) => false,
        };
        if !holds {
            problems.push(format!(
                "{file} {name} is {} (expected {want})",
                field.map_or("absent".to_owned(), ToString::to_string)
            ));
        }
    }
}

/// Crockford base32 as a ULID spells it, upper case only.
const ULID_DIGITS: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A stub server this harness started for one case: stopped when the
/// run's own scope ends, whatever the verdict.
struct StubServer {
    child: std::process::Child,
    origin: String,
}

impl Drop for StubServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Start `script` under the fixture interpreter on a free loopback port,
/// the port in `WEBPROBE_SERVE_PORT`, and wait, bounded, until it
/// listens. A server that exits or never listens fails the case by
/// name: nothing here is a skip.
fn stub_server(script: &Path, tmp: &Path) -> Result<StubServer, String> {
    let named = |error: std::io::Error| format!("{}: {error}", script.display());
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(named)?;
    let port = listener.local_addr().map_err(named)?.port();
    drop(listener);
    let mut child = Command::new("/usr/bin/python3")
        .arg(script)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .env("TMPDIR", tmp)
        .env("WEBPROBE_SERVE_PORT", port.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(named)?;
    let origin = format!("http://127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        if child.try_wait().map_err(named)?.is_some() {
            return Err(format!(
                "{}: it exited before it listened",
                script.display()
            ));
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "{}: it did not listen within 10 s",
                script.display()
            ));
        }
        thread::sleep(Duration::from_millis(25));
    }
    Ok(StubServer { child, origin })
}

/// `file-has=REL~TEXT`: the case's REL holds TEXT — a stub's request
/// record, so a case over a stub that was never asked cannot pass.
/// `run-file=REL~GOLDEN[,REL~GOLDEN…]`: in every run directory each REL
/// is byte for byte the case's GOLDEN, and `result.json` records it as
/// an artifact whose `rel`, `sha256` and `bytes` are the file's own.
/// `run-tree-lacks=REL,…`: no run directory holds REL. `record-lacks=TEXT`:
/// neither stream nor any record file holds TEXT — the files a run's
/// readers parse, as distinct from a file it fetched, which is the body
/// as served. `record-has=TEXT`: every run directory's record files hold
/// TEXT.
fn tree_checks(
    case: &Case,
    dir: &Path,
    state: &Path,
    stdout: &str,
    stderr: &str,
    problems: &mut Vec<String>,
) {
    if let Some(specs) = case.option("file-has") {
        // Several, comma-separated, must each hold.
        for spec in specs.split(',') {
            match spec.split_once('~') {
                Some((rel, text)) => {
                    let text = text.replace("%20", " ");
                    match fs::read_to_string(dir.join(rel)) {
                        Ok(held) if held.contains(&text) => {}
                        Ok(_) => problems.push(format!("{rel} lacks {text:?}")),
                        Err(error) => problems.push(format!("{rel}: {error}")),
                    }
                }
                None => problems.push(format!("file-has {spec:?} is not REL~TEXT")),
            }
        }
    }
    let runs: Vec<PathBuf> = fs::read_dir(state.join("webprobe").join("runs"))
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .collect()
        })
        .unwrap_or_default();
    for run in &runs {
        if let Some(spec) = case.option("run-file") {
            for one in spec.split(',') {
                let Some((rel, golden)) = one.split_once('~') else {
                    problems.push(format!("run-file {one:?} is not REL~GOLDEN"));
                    continue;
                };
                let describe = |held: Result<Vec<u8>, std::io::Error>, name: &str| match held {
                    Ok(bytes) => {
                        format!("{name} of {} bytes, sha256 {}", bytes.len(), sha256(&bytes))
                    }
                    Err(error) => format!("{name}: {error}"),
                };
                let got = fs::read(run.join(rel));
                let want = fs::read(dir.join(golden));
                match (&got, &want) {
                    (Ok(got), Ok(want)) if got == want => {
                        let digest = sha256(got);
                        let recorded = fs::read(run.join("result.json"))
                            .ok()
                            .and_then(|bytes| {
                                serde_json::from_slice::<serde_json::Value>(&bytes).ok()
                            })
                            .is_some_and(|record| {
                                records_artifact(&record, rel, &digest, got.len())
                            });
                        if !recorded {
                            problems.push(format!(
                                "result.json records no artifact {rel} with the file's own \
                                 sha256 and bytes"
                            ));
                        }
                    }
                    _ => problems.push(format!(
                        "run tree {rel} is not the golden: {}, {}",
                        describe(got, "fetched"),
                        describe(want, golden)
                    )),
                }
            }
        }
        if let Some(list) = case.option("run-tree-lacks") {
            for rel in list.split(',') {
                if run.join(rel).exists() {
                    problems.push(format!(
                        "run tree holds {rel}, which the case says is left behind"
                    ));
                }
            }
        }
    }
    if let Some(text) = case.option("record-lacks") {
        for run in &runs {
            for name in RECORDS {
                if fs::read(run.join(name)).is_ok_and(|bytes| {
                    bytes
                        .windows(text.len())
                        .any(|held| held == text.as_bytes())
                }) {
                    problems.push(format!("run tree {name} holds {text:?}"));
                }
            }
        }
        for (stream, text_) in [("stdout", stdout), ("stderr", stderr)] {
            if text_.contains(text) {
                problems.push(format!("{stream} holds {text:?}"));
            }
        }
    }
    // `record-has=TEXT`: every run directory's record files hold TEXT,
    // the inverse of `record-lacks=` — for a statement a step owes a
    // caller that reads the record and nothing else.
    if let Some(text) = case.option("record-has") {
        if runs.is_empty() {
            problems.push("record-has saw no run directory".to_owned());
        }
        for run in &runs {
            let held = RECORDS.iter().any(|name| {
                fs::read(run.join(name)).is_ok_and(|bytes| {
                    bytes
                        .windows(text.len())
                        .any(|held| held == text.as_bytes())
                })
            });
            if !held {
                problems.push(format!(
                    "no record file of {} holds {text:?}",
                    run.display()
                ));
            }
        }
    }
}

/// `pid-gone=REL`: every process id the case's REL names, one a line, is
/// gone once the run has ended — read from `/proc`, not inferred from a
/// clock. A process that outlived the step is alive here; a zombie is
/// alive too, since it has not been reaped.
fn pid_gone(case: &Case, dir: &Path, problems: &mut Vec<String>) {
    let Some(rel) = case.option("pid-gone") else {
        return;
    };
    match fs::read_to_string(dir.join(rel)) {
        Ok(held)
            if held
                .split_whitespace()
                .any(|pid| pid.parse::<i32>().is_ok()) =>
        {
            for pid in held
                .split_whitespace()
                .filter_map(|pid| pid.parse::<i32>().ok())
            {
                if Path::new(&format!("/proc/{pid}")).exists() {
                    problems.push(format!("process {pid} of {rel} is alive after the run"));
                }
            }
        }
        Ok(_) => problems.push(format!("{rel} names no process id")),
        Err(error) => problems.push(format!("{rel}: {error}")),
    }
}

/// Whether `value` holds an artifact entry with this `rel`, digest and
/// length.
fn records_artifact(value: &serde_json::Value, rel: &str, sha256: &str, bytes: usize) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            let itself = map.get("rel").and_then(serde_json::Value::as_str) == Some(rel)
                && map.get("sha256").and_then(serde_json::Value::as_str) == Some(sha256)
                && map.get("bytes").and_then(serde_json::Value::as_u64) == Some(bytes as u64);
            itself
                || map
                    .values()
                    .any(|value| records_artifact(value, rel, sha256, bytes))
        }
        serde_json::Value::Array(items) => items
            .iter()
            .any(|value| records_artifact(value, rel, sha256, bytes)),
        _ => false,
    }
}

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
        if (verb == "run" || verb == "session") && times != 1 {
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

/// Nothing the binary stages may outlive the run: no `.webprobe-input-*`
/// file in the suite copy (the binary reads documents in memory and
/// writes none) and nothing in the private temporary directory.
fn leftovers(suite: &Path, tmp: &Path, problems: &mut Vec<String>) -> Result<(), String> {
    let mut stack = vec![suite.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|error| format!("{}: {error}", dir.display()))?;
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name();
            let kind = entry.file_type().map_err(|error| error.to_string())?;
            if name.to_string_lossy().starts_with(".webprobe-input-") {
                problems.push(format!(
                    "a `.webprobe-input-*` file appeared: {}",
                    entry.path().display()
                ));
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

/// Session cases (`verb=session`): the case's NDJSON command stream is
/// fed on stdin to `webprobe session`, and the wire it writes is judged
/// against the case's `wire=` file, one expectation per line:
///
/// ```text
/// # a comment
/// types hello,ready,result,summary      these event types occur in this order (a subsequence)
/// statuses pass,invalid                 every result's status, exactly and in order
/// hello protocol="webprobe-session/1"   a field of the first event of that type
/// result#2 cancelled=true               … of the second; `#last` is the last
/// ready browser.version=~1.             `~PREFIX` a string starting with PREFIX
/// ready grant.id=present                `present` / `absent` for the key itself
/// lacks "type":"flow"                   text stdout must not hold
/// secret s3cr3t-value                   text absent from both streams and the state tree
/// partition                             the meter scopes partition the session's whole
/// ```
///
/// Field paths are dotted (`meters.net.requests`), an array index a
/// number. Values are the field's JSON spelling (`null`, `7`, `"x"`).
///
/// Judge one session case's wire and state tree.
pub(crate) fn session_check(
    case: &Case,
    dir: &Path,
    state: &Path,
    stdout: &[u8],
    stderr: &[u8],
    problems: &mut Vec<String>,
) {
    let Some(name) = case.option("wire") else {
        problems.push("a session case names no wire= file".to_owned());
        return;
    };
    let spec = match fs::read_to_string(dir.join(name)) {
        Ok(spec) => spec,
        Err(error) => {
            problems.push(format!("wire={name}: {error}"));
            return;
        }
    };
    let text = String::from_utf8_lossy(stdout);
    let mut events = Vec::new();
    for line in text.lines() {
        match serde_json::from_str::<serde_json::Value>(line) {
            Ok(value)
                if value
                    .get("type")
                    .and_then(serde_json::Value::as_str)
                    .is_some() =>
            {
                events.push(value);
            }
            _ => problems.push(format!("the wire line {line:?} is no typed JSON event")),
        }
    }
    let kind = |event: &serde_json::Value| {
        event
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    if events.first().map(kind).as_deref() != Some("hello") {
        problems.push("the wire does not open with hello".to_owned());
    }
    // Every line the session wrote meets the published wire contract,
    // and its hello names the contract's protocol and capabilities. A
    // refusal is named by instance path and keyword, never by a value
    // the line may hold beside a secret.
    match crate::contracts() {
        Ok(registry) => {
            let known = crate::wire::known_types(&registry).unwrap_or_else(|why| {
                problems.push(why);
                Vec::new()
            });
            for (index, event) in events.iter().enumerate() {
                // A type the schema does not name is a later build's,
                // which a reader skips.
                if event
                    .get("type")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|kind| !known.iter().any(|known| known == kind))
                {
                    continue;
                }
                if let Err(why) = registry.validate(crate::wire::SCHEMA, "/$defs/out", event) {
                    problems.push(format!(
                        "wire line {} ({}) breaks the session contract at {}",
                        index + 1,
                        kind(event),
                        why.brief()
                    ));
                }
            }
            if let Some(hello) = events.first().filter(|event| kind(event) == "hello") {
                problems.extend(crate::wire::hello_contract(&registry, hello));
            }
        }
        Err(why) => problems.push(why),
    }
    for line in spec.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        let rest = rest.trim();
        match word {
            "types" => {
                let kinds: Vec<String> = events.iter().map(kind).collect();
                let mut at = 0;
                for wanted in rest.split(',') {
                    match kinds[at..].iter().position(|kind| kind == wanted) {
                        Some(found) => at += found + 1,
                        None => {
                            problems.push(format!(
                                "no {wanted} event follows position {at}: {kinds:?}"
                            ));
                            break;
                        }
                    }
                }
            }
            "statuses" => {
                let statuses: Vec<&str> = events
                    .iter()
                    .filter(|event| kind(event) == "result")
                    .filter_map(|event| event.get("status").and_then(serde_json::Value::as_str))
                    .collect();
                let wanted: Vec<&str> = rest.split(',').collect();
                if statuses != wanted {
                    problems.push(format!("result statuses {statuses:?}, want {wanted:?}"));
                }
            }
            "lacks" => {
                if text.contains(rest) {
                    problems.push(format!("the wire holds {rest:?}"));
                }
            }
            "secret" => secret_absent(rest, stdout, stderr, state, problems),
            "partition" => {
                if let Err(why) = wire_partition(&events) {
                    problems.push(why);
                }
            }
            selector => wire_field(selector, rest, &events, problems),
        }
    }
}

/// `<type>[#n|#last] <path>=<value>`: one field of one event.
fn wire_field(
    selector: &str,
    rest: &str,
    events: &[serde_json::Value],
    problems: &mut Vec<String>,
) {
    let (kind, nth) = selector.split_once('#').unwrap_or((selector, "1"));
    let of_kind: Vec<&serde_json::Value> = events
        .iter()
        .filter(|event| event.get("type").and_then(serde_json::Value::as_str) == Some(kind))
        .collect();
    let event = match nth {
        "last" => of_kind.last().copied(),
        n => n
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|n| of_kind.get(n).copied()),
    };
    let Some(event) = event else {
        problems.push(format!("no {selector} event on the wire"));
        return;
    };
    let Some((path, want)) = rest.split_once('=') else {
        problems.push(format!("wire line {selector} {rest:?} is not PATH=VALUE"));
        return;
    };
    let found = path.split('.').try_fold(event, |at, key| match at {
        serde_json::Value::Array(items) => key.parse::<usize>().ok().and_then(|n| items.get(n)),
        _ => at.get(key),
    });
    let holds = match (want, want.strip_prefix('~'), found) {
        ("present", _, found) => found.is_some(),
        ("absent", _, found) => found.is_none(),
        (_, Some(prefix), Some(serde_json::Value::String(text))) => text.starts_with(prefix),
        (_, Some(_), _) => false,
        (_, None, Some(value)) => {
            serde_json::from_str::<serde_json::Value>(want).is_ok_and(|want| want == *value)
        }
        (_, None, None) => false,
    };
    if !holds {
        problems.push(format!(
            "{selector} {path} is {} (expected {want})",
            found.map_or("absent".to_owned(), ToString::to_string)
        ));
    }
}

/// A secret the case bound reaches neither stream nor any file the
/// session wrote under its state directory.
fn secret_absent(
    secret: &str,
    stdout: &[u8],
    stderr: &[u8],
    state: &Path,
    problems: &mut Vec<String>,
) {
    let needle = secret.as_bytes();
    let holds = |bytes: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
    if needle.is_empty() {
        problems.push("a secret line names no text".to_owned());
        return;
    }
    if holds(stdout) {
        problems.push(format!("the secret {secret:?} reached stdout"));
    }
    if holds(stderr) {
        problems.push(format!("the secret {secret:?} reached stderr"));
    }
    let mut stack = vec![state.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => stack.push(path),
                Ok(kind)
                    if kind.is_file()
                        && fs::read(&path).is_ok_and(|bytes| file_holds(&path, &bytes, needle)) =>
                {
                    problems.push(format!(
                        "the secret {secret:?} was written to {}",
                        path.strip_prefix(state).unwrap_or(&path).display()
                    ));
                }
                _ => {}
            }
        }
    }
}

/// The meter scopes partition the session: `ready` and every `result`
/// carry meters, a command scope has no queue wait and outlasts its
/// own command, its charge is exactly the reservation times its wall
/// time, and the scopes sum to no more than the summary's whole, whose
/// command time is exactly the commands' sum.
fn wire_partition(events: &[serde_json::Value]) -> Result<(), String> {
    fn of<'a>(
        events: &'a [serde_json::Value],
        kind: &'a str,
    ) -> impl Iterator<Item = &'a serde_json::Value> {
        events.iter().filter(move |event| {
            event.get("type").and_then(serde_json::Value::as_str) == Some(kind)
        })
    }
    let number = |meters: &serde_json::Value, key: &str| -> Result<u64, String> {
        meters
            .get(key)
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("meters.{key} is not a number in {meters}"))
    };
    let ready = of(events, "ready")
        .next()
        .and_then(|event| event.get("meters"))
        .ok_or("ready carries no meters")?;
    let summary = of(events, "summary")
        .next()
        .and_then(|event| event.get("meters"))
        .ok_or("the summary carries no meters")?;
    let mut wall = number(ready, "browser_wall_ms")?;
    let mut commands = 0;
    for result in of(events, "result") {
        let meters = result
            .get("meters")
            .ok_or_else(|| format!("a result carries no meters: {result}"))?;
        let scope = number(meters, "browser_wall_ms")?;
        wall += scope;
        if number(meters, "queued_ms")? != 0 || number(meters, "queue_bypassed")? != 0 {
            return Err(format!("a command scope has a queue wait: {meters}"));
        }
        let command = number(meters, "command_wall_ms")?;
        if command > scope {
            return Err(format!("a command outlasts its scope: {meters}"));
        }
        commands += command;
        let mem = meters["reservation"]["mem_mib"].as_u64().unwrap_or(0);
        if number(meters, "mem_mib_ms")? != mem * scope {
            return Err(format!("a command's charge is not exact: {meters}"));
        }
    }
    let whole = number(summary, "browser_wall_ms")?;
    if wall > whole {
        return Err(format!(
            "the scopes sum to {wall} ms, past the whole {whole}"
        ));
    }
    if number(summary, "command_wall_ms")? != commands {
        return Err("the summary's command wall time is not the commands' sum".to_owned());
    }
    Ok(())
}

/// `status-after=empty`: once the session has exited, `webprobe status`
/// over the case's ledger reports no grant — the lease is free.
pub(crate) fn session_status_after(
    case: &Case,
    binary: &Path,
    ledger: &Path,
    problems: &mut Vec<String>,
) {
    match case.option("status-after") {
        None => return,
        Some("empty") => {}
        Some(other) => {
            problems.push(format!("status-after={other} is not empty"));
            return;
        }
    }
    let output = std::process::Command::new(binary)
        .args(["status", "--format", "json"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("WEBPROBE_LEDGER", ledger)
        .output();
    let output = match output {
        Ok(output) => output,
        Err(error) => {
            problems.push(format!("webprobe status: {error}"));
            return;
        }
    };
    let verdict = serde_json::from_slice::<serde_json::Value>(&output.stdout)
        .ok()
        .and_then(|value| value.get("verdict").cloned());
    match verdict.as_ref().and_then(|verdict| verdict.get("grants")) {
        Some(serde_json::Value::Array(grants)) if grants.is_empty() => {}
        other => problems.push(format!(
            "webprobe status after the session lists grants {other:?}"
        )),
    }
    if output.status.code() != Some(0) {
        problems.push(format!(
            "webprobe status after the session exited {:?}: {}",
            output.status.code(),
            verdict.map_or_else(String::new, |verdict| verdict["reason"].to_string())
        ));
    }
}

// The leak scan over a file of the run tree. A JSON record (`.json`,
// `.ndjson`) is read as JSON, so a secret is looked for the way the
// records redact it: inside a key or a string by substring, and in a
// number only when the number's whole literal is the secret. A figure
// that merely contains the secret's digits is no leak. Any other file,
// and a JSON record that does not parse, is scanned for the bytes.

/// Every JSON value `bytes` holds, when `path` names a JSON record and
/// the whole file parses: one document for `.json`, one per line for
/// `.ndjson`.
fn json_values(path: &Path, bytes: &[u8]) -> Option<Vec<serde_json::Value>> {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("json") => serde_json::from_slice(bytes).ok().map(|value| vec![value]),
        Some("ndjson") => bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).ok())
            .collect(),
        _ => None,
    }
}

fn json_token_hit(value: &serde_json::Value, needle: &str) -> bool {
    match value {
        serde_json::Value::String(text) => text.contains(needle),
        serde_json::Value::Number(number) => number.to_string() == needle,
        serde_json::Value::Array(items) => items.iter().any(|item| json_token_hit(item, needle)),
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(key, item)| key.contains(needle) || json_token_hit(item, needle)),
        _ => false,
    }
}

/// Whether the file's bytes hold `needle`, by token for a JSON record.
pub(crate) fn file_holds(path: &Path, bytes: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    match (json_values(path, bytes), std::str::from_utf8(needle)) {
        (Some(values), Ok(needle)) => values.iter().any(|value| json_token_hit(value, needle)),
        _ => needle.len() <= bytes.len() && bytes.windows(needle.len()).any(|w| w == needle),
    }
}

/// How many strings of `json` stand as object keys: a string followed
/// by a colon.
fn key_count(json: &[u8]) -> usize {
    let mut keys = 0;
    let mut at = 0;
    while at < json.len() {
        if json[at] == b'"' {
            at += 1;
            while at < json.len() && json[at] != b'"' {
                at += if json[at] == b'\\' { 2 } else { 1 };
            }
            at += 1;
            let rest = json.get(at..).unwrap_or_default();
            if rest.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b':') {
                keys += 1;
            }
        } else {
            at += 1;
        }
    }
    keys
}

/// Whether `path` names a JSON record that does not parse as one, or
/// that holds a key twice (a value that broke out of its string).
pub(crate) fn json_malformed(path: &Path, bytes: &[u8]) -> bool {
    matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("json" | "ndjson")
    ) && match json_values(path, bytes) {
        None => true,
        Some(values) => {
            let kept: usize = values
                .iter()
                .map(|value| key_count(value.to_string().as_bytes()))
                .sum();
            kept != key_count(bytes)
        }
    }
}
