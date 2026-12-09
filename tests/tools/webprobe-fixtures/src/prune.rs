//! The prune suite: `webprobe prune` and `webprobe runs pin` against a
//! runs root seeded per case in scratch, with a per-case ledger in which
//! the harness proves each seeded run live, dead or unknown.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use webprobe_lease::{
    Candidates, Class, Grant, LeaseRequest, Ledger, Outcome, Probes, Request, Source, StatfsProbe,
    Ulid, locate_with,
};

use crate::Selection;

const HOUR_MS: u64 = 60 * 60 * 1000;

/// Every refusal a plan names and every code the verbs raise must be
/// shown by a passing case.
const WITNESSED: [&str; 7] = [
    "run-live",
    "tier-fresh",
    "tier-recent-failure",
    "tier-unrecorded",
    "pin-exists",
    "reclaimable",
    "pinned",
];

/// The outcome of the suite.
pub(crate) struct Tally {
    pub(crate) selected: usize,
    pub(crate) passed: usize,
    pub(crate) failures: Vec<String>,
}

struct Case {
    name: String,
    exit: i32,
    options: Vec<(String, String)>,
}

impl Case {
    fn all(&self, key: &str) -> impl Iterator<Item = &str> {
        self.options
            .iter()
            .filter(move |(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn one(&self, key: &str) -> Option<&str> {
        self.all(key).next()
    }
}

/// The names of the suite's cases.
pub(crate) fn names(suite: &Path) -> Result<Vec<String>, String> {
    Ok(cases(suite)?.into_iter().map(|case| case.name).collect())
}

fn cases(suite: &Path) -> Result<Vec<Case>, String> {
    let path = suite.join("expect.txt");
    let mut out = Vec::new();
    for (line, fields) in crate::manifest::rows(&path)? {
        let at = format!("{}:{line}", path.display());
        let [name, exit, rest @ ..] = fields.as_slice() else {
            return Err(format!("{at}: expected `case exit [key=value]`"));
        };
        let exit = exit
            .parse()
            .map_err(|_| format!("{at}: exit {exit:?} is not a number"))?;
        let mut options = Vec::new();
        for option in rest {
            let (key, value) = option
                .split_once('=')
                .ok_or_else(|| format!("{at}: option {option:?} is not key=value"))?;
            options.push((key.to_owned(), value.to_owned()));
        }
        out.push(Case {
            name: format!("prune/{name}"),
            exit,
            options,
        });
    }
    Ok(out)
}

pub(crate) fn suite(
    binary: &Path,
    suite: &Path,
    selection: &Selection,
    scratch: &Path,
    keep: bool,
) -> Result<Tally, String> {
    let all = cases(suite)?;
    let mut failures = Vec::new();
    let mut names = BTreeSet::new();
    for case in &all {
        if !names.insert(&case.name) {
            failures.push(format!("{}: case listed twice", case.name));
        }
    }
    let selected: Vec<&Case> = all
        .iter()
        .filter(|case| selection.takes(&case.name))
        .collect();
    let mut passed = 0;
    let mut witnessed = BTreeSet::new();
    for (index, case) in selected.iter().enumerate() {
        let dir = scratch.join(format!("prune-{index:03}"));
        let outcome = one(binary, case, &dir);
        match outcome {
            Ok((note, seen)) => {
                passed += 1;
                witnessed.extend(seen);
                println!("pass  {}{note}", case.name);
            }
            Err(why) => {
                println!("FAIL  {}  {why}", case.name);
                failures.push(format!("{}: {why}", case.name));
            }
        }
        // Immutable seeds are released before the scratch goes.
        release_immutable(&dir);
        if keep {
            println!("      scratch {}", dir.display());
        } else {
            let _ = fs::remove_dir_all(&dir);
        }
    }
    // The tiers are witnessed over the whole suite: a run handed only
    // some of its cases proves only what it selected.
    if selected.len() == all.len() {
        for spelling in WITNESSED {
            if !witnessed.contains(spelling) {
                failures.push(format!("prune: no passing case witnesses {spelling}"));
            }
        }
    }
    println!(
        "prune suite: {} cases, {passed} passed; witnessed: {}",
        selected.len(),
        witnessed.iter().cloned().collect::<Vec<_>>().join(", ")
    );
    Ok(Tally {
        selected: selected.len(),
        passed,
        failures,
    })
}

/// A seeded entry: its label, its on-disk name and how it was made.
struct Seed {
    label: String,
    name: String,
    kind: String,
}

/// A grant or a run-tree lock the harness holds for the length of one
/// case, proving its seed live.
struct Held {
    grant: Option<Grant<'static>>,
    lock: Option<fs::File>,
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(grant) = self.grant.take() {
            let _ = grant.release(&mut |_| {});
        }
        // The file's descriptor closes, releasing the flock.
        self.lock.take();
    }
}

/// Hold a run tree's `run.lock` exclusively for the rest of the case,
/// as a live vet does for its whole lifetime.
fn hold_run_lock(dir: &Path, held: &mut Vec<Held>) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let path = dir.join("run.lock");
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o666)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // SAFETY: the descriptor is open for the duration of the call.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(format!(
            "{}: flock: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    held.push(Held {
        grant: None,
        lock: Some(file),
    });
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// `48h`, `3d`, `30m`; a leading `-` dates it in the future.
fn age(spelling: &str) -> Result<i128, String> {
    let (sign, rest) = match spelling.strip_prefix('-') {
        Some(rest) => (-1i128, rest),
        None => (1, spelling),
    };
    let split = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let (digits, unit) = rest.split_at(split);
    let n: i128 = digits
        .parse()
        .map_err(|_| format!("age {spelling:?} is not a number and unit"))?;
    let scale = match unit {
        "m" => 60_000,
        "h" => i128::from(HOUR_MS),
        "d" => 24 * i128::from(HOUR_MS),
        _ => return Err(format!("age {spelling:?}: unit is not m, h or d")),
    };
    Ok(sign * n * scale)
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// A run directory as a finished run leaves it, with the given record.
fn run_dir(dir: &Path, record: &serde_json::Value) -> Result<(), String> {
    for sub in ["shots", "downloads", "net", "logs"] {
        fs::create_dir_all(dir.join(sub)).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    write(&dir.join("input.kdl"), b"probe { class light }\n")?;
    write(
        &dir.join("shots").join("page.png"),
        &[0x89, b'P', b'N', b'G', 1, 2, 3],
    )?;
    write(
        &dir.join("logs").join("console.txt"),
        b"line one\nline two\n",
    )?;
    symlink("../input.kdl", dir.join("logs").join("input-link"))
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut bytes = serde_json::to_vec_pretty(record).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    write(&dir.join("run.json"), &bytes)
}

/// Seed one `seed=<label>/<kind>[/<age>[/<exit>]]` entry.
fn seed(
    spec: &str,
    index: usize,
    runs: &Path,
    outside: &Path,
    ledger_root: &Path,
    ledger: &'static Ledger,
    held: &mut Vec<Held>,
) -> Result<Seed, String> {
    let parts: Vec<&str> = spec.split('/').collect();
    let (label, kind) = match parts.as_slice() {
        [label, kind, ..] => ((*label).to_owned(), (*kind).to_owned()),
        _ => return Err(format!("seed={spec} is not label/kind[/age[/exit]]")),
    };
    let offset = match parts.get(2) {
        Some(spelling) => age(spelling)?,
        None => i128::from(48 * HOUR_MS),
    };
    let exit: u8 = match parts.get(3) {
        Some(code) => code
            .parse()
            .map_err(|_| format!("seed={spec}: exit is not a number"))?,
        None => 0,
    };
    let now = i128::from(now_ms());
    let finish = u64::try_from(now - offset).map_err(|_| format!("seed={spec}: age too large"))?;
    let start = finish.saturating_sub(100);
    let mut entropy = [0u8; 10];
    entropy[0] = 0xA5;
    entropy[8] = (index >> 8) as u8;
    entropy[9] = index as u8;
    let mut id = Ulid::from_parts(start, entropy)
        .ok_or_else(|| format!("seed={spec}: no ULID for {start}"))?
        .to_string();
    let grants = ledger_root.join("grants");
    let dead_lock = |id: &str| write(&grants.join(format!("{id}.lock")), b"");
    let record = |id: &str| {
        serde_json::json!({
            "schemaVersion": 1,
            "runid": id,
            "verb": "vet",
            "exit_code": exit,
            "duration_ms": 100,
            "finished_at_ms": finish,
        })
    };
    let name = match kind.as_str() {
        "dead" | "immutable" | "linkout" => {
            run_dir(&runs.join(&id), &record(&id))?;
            dead_lock(&id)?;
            if kind == "immutable" {
                let child = runs.join(&id).join("logs").join("console.txt");
                let status = Command::new("/usr/bin/chattr")
                    .arg("+i")
                    .arg(&child)
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .output()
                    .map_err(|e| format!("chattr: {e}"))?;
                if !status.status.success() {
                    return Err(format!(
                        "chattr +i {}: {}",
                        child.display(),
                        String::from_utf8_lossy(&status.stderr).trim()
                    ));
                }
            }
            if kind == "linkout" {
                symlink(outside, runs.join(&id).join("logs").join("escape"))
                    .map_err(|e| format!("{}: {e}", id))?;
            }
            id
        }
        "duration" => {
            // No wall-clock finish: the age is start plus duration.
            let mut r = record(&id);
            if let Some(o) = r.as_object_mut() {
                o.remove("finished_at_ms");
            }
            r["duration_ms"] = serde_json::json!(100);
            run_dir(&runs.join(&id), &r)?;
            dead_lock(&id)?;
            id
        }
        "marked" => {
            // A secret equal to the wall-clock finish redacted it to
            // its marker: the age is start plus duration.
            let mut r = record(&id);
            r["finished_at_ms"] = serde_json::json!("«secret:pin»");
            run_dir(&runs.join(&id), &r)?;
            dead_lock(&id)?;
            id
        }
        "noclock" => {
            let mut r = record(&id);
            if let Some(o) = r.as_object_mut() {
                o.remove("finished_at_ms");
                o.remove("duration_ms");
            }
            run_dir(&runs.join(&id), &r)?;
            dead_lock(&id)?;
            id
        }
        "interim" => {
            let mut r = record(&id);
            r["exit_code"] = serde_json::Value::Null;
            run_dir(&runs.join(&id), &r)?;
            dead_lock(&id)?;
            id
        }
        "unknown" => {
            // Never granted: no lock file, so liveness is unprovable.
            run_dir(&runs.join(&id), &record(&id))?;
            id
        }
        "vet" => {
            // A finished vet: its own `run.lock` stands free beside the
            // final record, and no grant lock exists at all.
            run_dir(&runs.join(&id), &record(&id))?;
            write(&runs.join(&id).join("run.lock"), b"")?;
            id
        }
        "vetlive" => {
            run_dir(&runs.join(&id), &record(&id))?;
            hold_run_lock(&runs.join(&id), held)?;
            id
        }
        "vetinterim" => {
            // An interrupted vet: the lock is free but no verdict was
            // recorded, so liveness stays unknown.
            let mut r = record(&id);
            r["exit_code"] = serde_json::Value::Null;
            run_dir(&runs.join(&id), &r)?;
            write(&runs.join(&id).join("run.lock"), b"")?;
            id
        }
        "live" => {
            let grant = hold(ledger, outside)?;
            id = grant.id().to_string();
            run_dir(&runs.join(&id), &record(&id))?;
            held.push(Held {
                grant: Some(grant),
                lock: None,
            });
            id
        }
        "legacy" => {
            let name = format!("vet-{finish}-{}", 4000 + index);
            run_dir(&runs.join(&name), &serde_json::json!({"verb": "vet"}))?;
            name
        }
        "escape" => {
            // A run-shaped directory outside the root, linked in.
            let target = outside.join(&id);
            run_dir(&target, &record(&id))?;
            dead_lock(&id)?;
            symlink(&target, runs.join(&id)).map_err(|e| format!("{id}: {e}"))?;
            id
        }
        other => return Err(format!("seed kind {other} is unknown")),
    };
    Ok(Seed { label, name, kind })
}

fn hold(ledger: &'static Ledger, scratch: &Path) -> Result<Grant<'static>, String> {
    let source = Source::host();
    let parent = ledger
        .parent_slice(&source)
        .map_err(|e| format!("holder: {e}"))?;
    let request = Request::new(
        Class::Light.default_mem_mib(),
        Class::Light.default_millicores(),
    )
    .ok_or("holder: the reservation is not representable")?;
    let id = ledger.mint().map_err(|e| format!("holder: {e}"))?;
    let request = LeaseRequest::new(
        id,
        Class::Light,
        request,
        "fixture-holder",
        scratch.join("holder").to_string_lossy(),
    )
    .with_wait_timeout_ms(10_000);
    let now = webprobe_lease::now_ms().map_err(|e| format!("holder: {e}"))?;
    let outcome = ledger.request(
        request,
        Probes::new(source, parent.cpu_stat()),
        now,
        &mut |_| {},
    );
    let outcome = match outcome {
        Outcome::Queued(ticket) => ticket.wait(&mut |_| {}),
        other => other,
    };
    match outcome {
        Outcome::Granted(grant) => Ok(grant),
        Outcome::Refused(refused) => Err(format!("holder refused: {refused}")),
        Outcome::Timeout(timed) => Err(format!("holder not granted within {} ms", timed.waited_ms)),
        Outcome::Queued(_) => Err("holder still queued".to_owned()),
    }
}

/// Every path under `root` with its kind and bytes (or link target), in
/// sorted order; nothing is followed.
fn snapshot(root: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(at) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&at) else {
            continue;
        };
        let rel = at.strip_prefix(root).unwrap_or(&at).to_path_buf();
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&at)
                .map(|t| t.display().to_string())
                .unwrap_or_default();
            out.push((rel, format!("link {target}")));
        } else if meta.is_dir() {
            out.push((rel, "dir".to_owned()));
            if let Ok(entries) = fs::read_dir(&at) {
                stack.extend(entries.filter_map(Result::ok).map(|e| e.path()));
            }
        } else {
            let bytes = fs::read(&at).unwrap_or_default();
            out.push((rel, format!("file {}", crate::run::sha256(&bytes))));
        }
    }
    out.sort();
    out
}

fn release_immutable(dir: &Path) {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(at) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&at) else {
            continue;
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            if let Ok(entries) = fs::read_dir(&at) {
                stack.extend(entries.filter_map(Result::ok).map(|e| e.path()));
            }
        } else if meta.is_file() && at.file_name().is_some_and(|n| n == "console.txt") {
            let _ = Command::new("/usr/bin/chattr")
                .arg("-i")
                .arg(&at)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// The arguments, with `@label` replaced by the seeded name.
fn argv(case: &Case, seeds: &[Seed], runs: &Path) -> Result<Vec<String>, String> {
    let args = case.one("args").ok_or("no args=")?;
    args.split_whitespace()
        .map(|word| match word.strip_prefix('@') {
            Some("runs") => Ok(runs.to_string_lossy().into_owned()),
            Some(label) => seeds
                .iter()
                .find(|s| s.label == label)
                .map(|s| s.name.clone())
                .ok_or_else(|| format!("@{label} names no seed")),
            None => Ok(word.to_owned()),
        })
        .collect()
}

struct Ran {
    exit: Option<i32>,
    stdout: String,
    stderr: String,
    ms: u128,
}

fn invoke(binary: &Path, env: &Env, args: &[String]) -> Result<Ran, String> {
    let mut command = Command::new(binary);
    command
        .args(args)
        .current_dir(&env.home)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &env.home)
        .env("TMPDIR", &env.tmp)
        .env("XDG_STATE_HOME", &env.state)
        .env("WEBPROBE_LEDGER", &env.ledger)
        .env("LANG", "C")
        .envs(env.extra.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null());
    let started = Instant::now();
    let output = command
        .output()
        .map_err(|e| format!("spawn {}: {e}", binary.display()))?;
    Ok(Ran {
        exit: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        ms: started.elapsed().as_millis(),
    })
}

/// Run the binary once with `document` on stdin, as a vet is invoked.
fn invoke_stdin(binary: &Path, env: &Env, args: &[String], document: &[u8]) -> Result<Ran, String> {
    use std::io::Write as _;
    let started = Instant::now();
    let mut child = Command::new(binary)
        .args(args)
        .current_dir(&env.home)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &env.home)
        .env("TMPDIR", &env.tmp)
        .env("XDG_STATE_HOME", &env.state)
        .env("WEBPROBE_LEDGER", &env.ledger)
        .env("LANG", "C")
        .envs(env.extra.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", binary.display()))?;
    {
        let mut stdin = child
            .stdin
            .take()
            .unwrap_or_else(|| unreachable!("the child was spawned with a piped stdin"));
        // EPIPE only means the child ended before reading it all.
        let _ = stdin.write_all(document);
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("wait {}: {e}", binary.display()))?;
    Ok(Ran {
        exit: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        ms: started.elapsed().as_millis(),
    })
}

struct Env {
    home: PathBuf,
    tmp: PathBuf,
    state: PathBuf,
    ledger: PathBuf,
    /// Extra variables the case's main invocation carries.
    extra: Vec<(String, String)>,
}

/// Run one case. `Ok` carries a note and what it witnessed.
fn one(binary: &Path, case: &Case, dir: &Path) -> Result<(String, Vec<String>), String> {
    let mut env = Env {
        home: dir.join("home"),
        tmp: dir.join("tmp"),
        state: dir.join("state"),
        ledger: dir.join("ledger"),
        extra: Vec::new(),
    };
    let outside = dir.join("outside");
    for path in [&env.home, &env.tmp, &env.state, &outside] {
        fs::create_dir_all(path).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    // `runs-at=NAME` seeds an absolute runs root of the case's own,
    // outside the state directory, for `--runs-dir` and its variable.
    let runs = match case.one("runs-at") {
        Some(name) => dir.join(name),
        None => env.state.join("webprobe").join("runs"),
    };
    let pinned = env.state.join("webprobe").join("pinned");
    fs::create_dir_all(&runs).map_err(|e| format!("{}: {e}", runs.display()))?;
    // The ledger the binary will locate, laid out by the same chain.
    let located = locate_with(
        &Candidates::with_override(env.ledger.to_string_lossy()),
        &StatfsProbe,
    )
    .map_err(|e| format!("ledger: {e}"))?;
    let ledger: &'static Ledger = Box::leak(Box::new(located));
    let mut held = Vec::new();
    let mut seeds = Vec::new();
    for (index, spec) in case.all("seed").enumerate() {
        seeds.push(seed(
            spec,
            index,
            &runs,
            &outside,
            &env.ledger,
            ledger,
            &mut held,
        )?);
    }
    if let Some(count) = case.one("seed-many") {
        let count: usize = count.parse().map_err(|_| "seed-many is not a number")?;
        for index in 0..count {
            let spec = format!("many{index}/unknown/48h");
            seeds.push(seed(
                &spec,
                1000 + index,
                &runs,
                &outside,
                &env.ledger,
                ledger,
                &mut held,
            )?);
        }
    }
    for spec in case.all("env") {
        let (name, value) = spec
            .split_once('=')
            .ok_or_else(|| format!("env={spec} is not NAME=VALUE"))?;
        let value = if value == "@runs" {
            runs.to_string_lossy().into_owned()
        } else {
            value.to_owned()
        };
        env.extra.push((name.to_owned(), value));
    }
    // `state=unnamed` leaves no usable state directory: neither
    // XDG_STATE_HOME nor HOME is absolute.
    match case.one("state") {
        None => {}
        Some("unnamed") => {
            env.extra
                .push(("XDG_STATE_HOME".to_owned(), "relative".to_owned()));
            env.extra.push(("HOME".to_owned(), "relative".to_owned()));
        }
        Some(other) => return Err(format!("state={other} is not unnamed")),
    }
    for pre in case.all("pre") {
        match pre.split_once(':') {
            Some(("pin", label)) => {
                let name = seeds
                    .iter()
                    .find(|s| s.label == label)
                    .map(|s| s.name.clone())
                    .ok_or_else(|| format!("pre=pin:{label} names no seed"))?;
                let ran = invoke(binary, &env, &["runs".into(), "pin".into(), name])?;
                if ran.exit != Some(0) {
                    return Err(format!(
                        "pre=pin:{label} exited {:?}: {}",
                        ran.exit,
                        ran.stderr.trim()
                    ));
                }
            }
            Some(("prune-log", "")) | Some(("prune-log", _)) => {
                write(&runs.join("prune-1.ndjson"), b"{}\n")?;
            }
            Some(("vet", label)) => {
                let document = b"probe \"prune-vet\" {\n    class light\n    page {\n        goto \"https://a.test/\"\n        expect \"1\" eq 1\n    }\n}\n";
                let ran = invoke_stdin(binary, &env, &["vet".to_owned()], document)?;
                if ran.exit != Some(0) {
                    return Err(format!(
                        "pre=vet:{label} exited {:?}: {}",
                        ran.exit,
                        ran.stderr.trim()
                    ));
                }
                // The run directory the vet just left, registered under
                // the label for tier= and gone= assertions.
                let known: Vec<String> = seeds.iter().map(|s| s.name.clone()).collect();
                let mut found = Vec::new();
                for entry in fs::read_dir(&runs).map_err(|e| format!("{}: {e}", runs.display()))? {
                    let name = entry
                        .map_err(|e| format!("{}: {e}", runs.display()))?
                        .file_name()
                        .to_string_lossy()
                        .into_owned();
                    if !known.contains(&name) {
                        found.push(name);
                    }
                }
                let [name] = found.as_slice() else {
                    return Err(format!(
                        "pre=vet:{label}: {} new run directories, expected one",
                        found.len()
                    ));
                };
                seeds.push(Seed {
                    label: label.to_owned(),
                    name: name.clone(),
                    kind: "vet".to_owned(),
                });
            }
            _ => {
                return Err(format!(
                    "pre={pre} is not pin:<label>, prune-log: or vet:<label>"
                ));
            }
        }
    }
    match case.one("ledger") {
        None => {}
        Some("file") => {
            fs::remove_dir_all(&env.ledger).map_err(|e| e.to_string())?;
            write(&env.ledger, b"not a directory\n")?;
        }
        Some(other) => return Err(format!("ledger={other} is not file")),
    }
    let runs_before = snapshot(&runs);
    let outside_before = snapshot(&outside);
    let pinned_before = snapshot(&pinned);
    let mut args = argv(case, &seeds, &runs)?;
    let structured = case.one("text") != Some("yes");
    if structured {
        args.extend(["--format".to_owned(), "ndjson".to_owned()]);
    }
    let ran = invoke(binary, &env, &args)?;
    drop(held);

    let mut problems = Vec::new();
    let mut seen = Vec::new();
    if ran.exit != Some(case.exit) {
        problems.push(format!("exit {:?} (expected {})", ran.exit, case.exit));
    }
    // A `'` in a needle stands for `"`, which a quoted field cannot hold.
    let unquote = |needle: &str| needle.replace('\'', "\"");
    for needle in case.all("stdout").map(unquote) {
        if !ran.stdout.contains(&needle) {
            problems.push(format!("stdout lacks {needle:?}"));
        }
    }
    for needle in case.all("stderr") {
        if !ran.stderr.contains(needle) {
            problems.push(format!("stderr lacks {needle:?}"));
        }
    }
    for code in ["run-live", "pin-exists"] {
        if ran.stderr.contains(&format!("{code}:")) && ran.exit == Some(case.exit) {
            seen.push(code.to_owned());
        }
    }
    let verdict = structured
        .then(|| {
            ran.stdout
                .lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .find(|v| v.get("type").and_then(serde_json::Value::as_str) == Some("verdict"))
        })
        .flatten();
    if structured && case.exit == 0 && verdict.is_none() {
        problems.push("no verdict event on stdout".to_owned());
    }
    let listed = |key: &str| -> BTreeMap<String, (String, String)> {
        verdict
            .as_ref()
            .and_then(|v| v.get(key))
            .and_then(serde_json::Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|e| {
                        Some((
                            e.get("name")?.as_str()?.to_owned(),
                            (
                                e.get("tier")?.as_str()?.to_owned(),
                                e.get("action")?.as_str()?.to_owned(),
                            ),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let entries = listed("entries");
    let pinned_list = listed("pinned");
    for want in case.all("tier") {
        let Some((label, tier)) = want.split_once(':') else {
            problems.push(format!("tier={want} is not label:tier"));
            continue;
        };
        let Some(seed) = seeds.iter().find(|s| s.label == label) else {
            problems.push(format!("tier={want}: no seed {label}"));
            continue;
        };
        let found = if tier == "pinned" {
            pinned_list.get(&seed.name)
        } else {
            entries.get(&seed.name)
        };
        match found {
            Some((got, _)) if got == tier => {
                seen.push(match tier {
                    "live" => "run-live".to_owned(),
                    "reclaimable" | "pinned" => tier.to_owned(),
                    other => format!("tier-{other}"),
                });
            }
            Some((got, _)) => problems.push(format!("{label} is tier {got}, not {tier}")),
            None => problems.push(format!("{label} ({}) is not in the plan", seed.name)),
        }
    }
    if let Some(n) = case.one("entries") {
        if n.parse::<usize>().ok() != Some(entries.len()) {
            problems.push(format!("the plan lists {} entries, not {n}", entries.len()));
        }
    }
    if let Some(field) = case.one("advisory") {
        let got = verdict
            .as_ref()
            .and_then(|v| v.get("advisory"))
            .is_some_and(|a| !a.is_null());
        if got != (field == "yes") {
            problems.push(format!("advisory present={got}, expected {field}"));
        }
    }
    // Deletion: exactly the `gone=` seeds left; everything else, and
    // everything outside the root, stands byte for byte.
    let gone: Vec<&str> = case.all("gone").collect();
    // A run a delete failed in may be part-deleted: present, but not
    // compared byte for byte.
    let partial: Vec<&str> = case.all("partial").collect();
    let skipped: Vec<&str> = gone.iter().chain(&partial).copied().collect();
    for seed in &seeds {
        let exists = fs::symlink_metadata(runs.join(&seed.name)).is_ok();
        let should = !gone.contains(&seed.label.as_str());
        if exists != should {
            problems.push(format!(
                "{} ({}) present={exists}, expected {should}",
                seed.label, seed.kind
            ));
        }
    }
    let runs_after = snapshot(&runs);
    let kept_before: Vec<&(PathBuf, String)> = runs_before
        .iter()
        .filter(|(rel, _)| !gone_rel(rel, &seeds, &skipped))
        .collect();
    let kept_after: Vec<&(PathBuf, String)> = runs_after
        .iter()
        .filter(|(rel, _)| !is_log(rel) || runs_before.iter().any(|(r, _)| r == rel))
        .filter(|(rel, _)| rel != Path::new("retention.lock"))
        .filter(|(rel, _)| !gone_rel(rel, &seeds, &partial))
        .collect();
    if kept_before != kept_after {
        problems.push("the runs root changed beyond the deleted runs".to_owned());
    }
    if snapshot(&outside) != outside_before {
        problems.push("a path outside the runs root changed".to_owned());
    }
    if case.one("pinned-unchanged") == Some("yes") && snapshot(&pinned) != pinned_before {
        problems.push("the pinned tree changed".to_owned());
    }
    // The prune log.
    let new_logs: Vec<PathBuf> = runs_after
        .iter()
        .filter(|(rel, _)| is_log(rel) && !runs_before.iter().any(|(r, _)| r == rel))
        .map(|(rel, _)| runs.join(rel))
        .collect();
    match case.one("log") {
        None | Some("no") => {
            if !new_logs.is_empty() {
                problems.push(format!(
                    "a prune log was written: {}",
                    new_logs[0].display()
                ));
            }
        }
        Some("yes") => match new_logs.as_slice() {
            [log] => {
                let text = fs::read_to_string(log).unwrap_or_default();
                let lines: Vec<&str> = text.lines().collect();
                let parsed = lines
                    .iter()
                    .all(|l| serde_json::from_str::<serde_json::Value>(l).is_ok());
                if !parsed || lines.is_empty() || !text.ends_with('\n') {
                    problems.push(format!("the prune log is not whole ndjson: {text:?}"));
                }
                for needle in case.all("log-has").map(unquote) {
                    if !text.contains(&needle) {
                        problems.push(format!("the prune log lacks {needle:?}"));
                    }
                }
            }
            other => problems.push(format!("expected one new prune log, found {}", other.len())),
        },
        Some(other) => problems.push(format!("log={other} is not yes or no")),
    }
    // Pins.
    for label in case.all("pinned") {
        let Some(seed) = seeds.iter().find(|s| s.label == label) else {
            problems.push(format!("pinned={label}: no seed"));
            continue;
        };
        let source = snapshot(&runs.join(&seed.name));
        let copy = snapshot(&pinned.join(&seed.name));
        if source.is_empty() || source != copy {
            problems.push(format!(
                "pinned/{} is not a byte copy of the run",
                seed.name
            ));
        }
        let pins = fs::read_to_string(pinned.join("pins.ndjson")).unwrap_or_default();
        if !pins
            .lines()
            .any(|l| l.contains(&format!("\"runid\":\"{}\"", seed.name)))
        {
            problems.push(format!("pins.ndjson does not record {}", seed.name));
        }
    }
    for label in case.all("not-pinned") {
        let Some(seed) = seeds.iter().find(|s| s.label == label) else {
            problems.push(format!("not-pinned={label}: no seed"));
            continue;
        };
        if fs::symlink_metadata(pinned.join(&seed.name)).is_ok() {
            problems.push(format!("pinned/{} exists", seed.name));
        }
    }
    if let Ok(entries) = fs::read_dir(&pinned) {
        for entry in entries.filter_map(Result::ok) {
            if entry.file_name().to_string_lossy().starts_with(".pin-") {
                problems.push(format!(
                    "a staged copy was left: {}",
                    entry.path().display()
                ));
            }
        }
    }
    if let Some(n) = case.one("pins") {
        let count = fs::read_to_string(pinned.join("pins.ndjson"))
            .map(|t| t.lines().count())
            .unwrap_or(0);
        if n.parse::<usize>().ok() != Some(count) {
            problems.push(format!("pins.ndjson holds {count} lines, not {n}"));
        }
    }
    if let Ok(entries) = fs::read_dir(&env.tmp)
        && entries.count() > 0
    {
        problems.push("temporary files were left behind".to_owned());
    }
    if problems.is_empty() {
        Ok((format!("  exit {}  {}ms", case.exit, ran.ms), seen))
    } else {
        let first = ran.stderr.lines().next().unwrap_or("").to_owned();
        Err(format!("{}; stderr: {first}", problems.join("; ")))
    }
}

fn is_log(rel: &Path) -> bool {
    let name = rel.to_string_lossy();
    rel.components().count() == 1 && name.starts_with("prune-") && name.ends_with(".ndjson")
}

fn gone_rel(rel: &Path, seeds: &[Seed], gone: &[&str]) -> bool {
    let Some(first) = rel.components().next() else {
        return false;
    };
    seeds
        .iter()
        .any(|s| gone.contains(&s.label.as_str()) && first.as_os_str() == s.name.as_str())
}
