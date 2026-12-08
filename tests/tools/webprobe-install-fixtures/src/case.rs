//! One install case: a scratch root, ledger and home; artifacts built
//! from specs and pinned by a generated local manifest; optional setup
//! steps; the binary as a child; then the checks every case ends with.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::archive;

/// How long an observed hold point may take to appear.
const HOLD_LIMIT: Duration = Duration::from_secs(30);
/// The plan refusals `browsers prune` prints.
pub(crate) const REFUSALS: [&str; 3] = ["version-current", "version-in-use", "version-unrecorded"];

/// How much of a held artifact is fed before the signal.
const HELD_PREFIX: usize = 512;

pub(crate) struct Case {
    pub(crate) name: String,
    pub(crate) exit: i32,
    /// Repeatable keys (`entry`, `pre`) keep every value in order.
    options: BTreeMap<String, Vec<String>>,
}

impl Case {
    fn one(&self, key: &str) -> Option<&str> {
        self.options
            .get(key)
            .and_then(|v| v.last())
            .map(String::as_str)
    }

    fn all(&self, key: &str) -> &[String] {
        self.options.get(key).map_or(&[], Vec::as_slice)
    }

    /// The archive specs the case's entries name.
    pub(crate) fn specs(&self) -> Vec<String> {
        self.all("entry")
            .iter()
            .filter_map(|e| e.split('/').nth(2).map(str::to_owned))
            .collect()
    }
}

pub(crate) struct Outcome {
    pub(crate) problems: Vec<String>,
    pub(crate) codes: Vec<String>,
}

/// Parse `expect.txt`: `name exit key=value...`, values may be quoted.
pub(crate) fn load(path: &Path) -> Result<Vec<Case>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut cases = Vec::new();
    let mut names = std::collections::BTreeSet::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = format!("{}:{}", path.display(), number + 1);
        let words = split(line).map_err(|why| format!("{at}: {why}"))?;
        let [name, exit, rest @ ..] = words.as_slice() else {
            return Err(format!("{at}: a case needs a name and an exit"));
        };
        let exit = exit.parse().map_err(|_| format!("{at}: exit `{exit}`"))?;
        let mut options: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for word in rest {
            let (key, value) = word
                .split_once('=')
                .ok_or_else(|| format!("{at}: `{word}` is not key=value"))?;
            options
                .entry(key.to_owned())
                .or_default()
                .push(value.to_owned());
        }
        if !names.insert(name.clone()) {
            return Err(format!("{at}: case {name} is listed twice"));
        }
        cases.push(Case {
            name: name.clone(),
            exit,
            options,
        });
    }
    Ok(cases)
}

fn split(line: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            _ => word.push(c),
        }
    }
    if quoted {
        return Err("unbalanced quote".to_owned());
    }
    if !word.is_empty() {
        words.push(word);
    }
    Ok(words)
}

/// The host platform in the manifest's and the archives' spellings.
struct Host {
    arch: &'static str,
    other_arch: &'static str,
    cft: &'static str,
    other_cft: &'static str,
    lightpanda: &'static str,
    other_lightpanda: &'static str,
}

fn host() -> Result<Host, String> {
    match std::env::consts::ARCH {
        "aarch64" => Ok(Host {
            arch: "arm64",
            other_arch: "x64",
            cft: "linux-arm64",
            other_cft: "linux64",
            lightpanda: "aarch64",
            other_lightpanda: "x86_64",
        }),
        "x86_64" => Ok(Host {
            arch: "x64",
            other_arch: "arm64",
            cft: "linux64",
            other_cft: "linux-arm64",
            lightpanda: "x86_64",
            other_lightpanda: "aarch64",
        }),
        other => Err(format!("no fixture platform for {other}")),
    }
}

/// The playwright engine zip's platform suffix for an arch: the arm64
/// builds carry `-arm64`, the x64 ones nothing.
fn playwright_platform(arch: &str) -> &'static str {
    if arch == "arm64" { "-arm64" } else { "" }
}

/// One manifest entry the case pins.
struct Pinned {
    kind: String,
    version: String,
    arch: String,
    url: String,
    artifact: PathBuf,
    sha256: String,
    size: u64,
    bytes: Vec<u8>,
    modifier: Option<String>,
}

struct Scratch {
    dir: PathBuf,
    root: PathBuf,
    ledger: PathBuf,
    home: PathBuf,
    data: PathBuf,
    tmp: PathBuf,
    manifest: PathBuf,
}

pub(crate) fn run(case: &Case, binary: &Path, suite: &Path, keep: bool) -> Result<Outcome, String> {
    let scratch = scratch(&case.name)?;
    let result = run_in(case, binary, suite, &scratch);
    release_immutable(&scratch);
    if keep {
        println!("  kept {}", scratch.dir.display());
    } else {
        let _ = fs::remove_dir_all(&scratch.dir);
    }
    result
}

fn scratch(name: &str) -> Result<Scratch, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "webprobe-install-{}-{}-{nanos}",
        std::process::id(),
        name
    ));
    let scratch = Scratch {
        root: dir.join("browsers"),
        ledger: dir.join("ledger"),
        home: dir.join("home"),
        data: dir.join("data"),
        tmp: dir.join("tmp"),
        manifest: dir.join("manifest.json"),
        dir,
    };
    for path in [&scratch.dir, &scratch.home, &scratch.tmp] {
        fs::create_dir_all(path).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(scratch)
}

fn run_in(case: &Case, binary: &Path, suite: &Path, scratch: &Scratch) -> Result<Outcome, String> {
    let host = host()?;
    let mut pins = pins(case, suite, scratch, &host)?;
    let handed = match case.one("artifact") {
        Some(form) => {
            let path = hand(form, &pins, scratch)?;
            never_fetched(&mut pins, scratch)?;
            Some(path)
        }
        None => None,
    };
    match case.one("manifest") {
        // The production manifest, whose https pins a local manifest
        // must refuse.
        Some("production") => {
            let committed = suite.join("../../../tools/webprobe/browsers.manifest.json");
            fs::copy(&committed, &scratch.manifest)
                .map_err(|e| format!("{}: {e}", committed.display()))?;
        }
        _ if !pins.is_empty() => {
            fs::write(&scratch.manifest, manifest(&pins)?).map_err(|e| e.to_string())?;
        }
        _ => {}
    }
    let env = environment(case, scratch, suite)?;
    for step in case.all("pre") {
        pre(step, case, binary, scratch, &env, &pins)?;
    }
    let args = case
        .one("args")
        .unwrap_or("browsers install")
        .split_whitespace()
        .map(|w| {
            w.replace("@MANIFEST@", &scratch.manifest.to_string_lossy())
                .replace("@SCRATCH@", &scratch.dir.to_string_lossy())
        })
        .collect::<Vec<_>>();
    let mut args = args;
    let doctor = args.first().is_some_and(|w| w == "doctor");
    // `capabilities` reads exactly what `doctor` reads, and changes
    // nothing either.
    let capabilities = args.first().is_some_and(|w| w == "capabilities");
    let local = case.one("manifest") != Some("none")
        && (doctor || capabilities || args.get(1).is_some_and(|w| w == "install"))
        && scratch.manifest.exists();
    if local {
        args.push("--manifest-file".to_owned());
        args.push(scratch.manifest.to_string_lossy().into_owned());
    }
    if let Some(path) = &handed {
        args.push("--artifact".to_owned());
        args.push(path.to_string_lossy().into_owned());
    }
    let mut holders = Vec::new();
    for value in case.all("hold") {
        holders.push(hold(value, scratch)?);
    }
    let prunes = args.get(1).is_some_and(|word| word == "prune");
    // A plain doctor changes nothing at all; `--launch` leases, so only
    // its ledger and in-use locks may change.
    let launches = doctor && args.iter().any(|word| word == "--launch");
    let before = (prunes || doctor || capabilities).then(|| snapshot(&scratch.dir));
    let started = Instant::now();
    let output = match case.one("signal") {
        Some(signal) => signalled(binary, &args, &env, signal, scratch, &pins)?,
        None => plain(binary, &args, &env)?,
    };
    let elapsed = started.elapsed();
    drop(holders);

    let mut problems = Vec::new();
    if output.0 != Some(case.exit) {
        problems.push(format!(
            "exit {:?}, expected {}; stderr: {}",
            output.0,
            case.exit,
            output.2.trim()
        ));
    }
    let mut codes = Vec::new();
    if let Some(code) = case.one("code") {
        if output.2.contains(&format!("webprobe: {code}: ")) {
            codes.push(code.to_owned());
        } else {
            problems.push(format!("stderr does not name {code}: {}", output.2.trim()));
        }
    }
    for want in case.all("stderr") {
        if !output.2.contains(want.as_str()) {
            problems.push(format!("stderr lacks {want:?}: {}", output.2.trim()));
        }
    }
    for want in case.all("stdout") {
        if !output.1.contains(want.as_str()) {
            problems.push(format!("stdout lacks {want:?}: {}", output.1.trim()));
        }
    }
    if let Some(min) = case.one("min-ms")
        && min
            .parse::<u128>()
            .is_ok_and(|min| elapsed.as_millis() < min)
    {
        problems.push(format!(
            "took {} ms, expected at least {min}",
            elapsed.as_millis()
        ));
    }
    match case.one("library") {
        Some("committed") => relmap::library(&output.1, suite, &mut problems)?,
        Some(other) => return Err(format!("library={other}")),
        None => {}
    }
    for name in case.all("golden") {
        golden(name, &output.1, suite, &mut problems)?;
    }
    after(case, scratch, &mut problems)?;
    for value in case.all("recorded-url") {
        recorded_url(value, scratch, &pins, &mut problems)?;
    }
    if prunes {
        pruned(case, &args, before.as_deref(), scratch, &mut problems)?;
    }
    if (doctor || capabilities)
        && let Some(before) = &before
    {
        unchanged(before, &snapshot(&scratch.dir), launches, &mut problems);
    }
    if fs::symlink_metadata(scratch.dir.join("executed")).is_ok() {
        problems.push("the PATH lightpanda was executed".to_owned());
    }
    // A plan refusal a passing prune case printed counts as witnessed.
    for refusal in REFUSALS {
        if prunes && output.1.contains(&format!(" {refusal} ")) {
            codes.push(refusal.to_owned());
        }
    }
    Ok(Outcome { problems, codes })
}

/// `golden=<name>`: the `capabilities` object of the `--format json`
/// stdout equals `golden/<name>.json`, key for key and in order. A
/// golden string `@STR@` stands for a non-empty string, `@BOOL@` for a
/// boolean, `@INT@` for an integer, `@SHA256@` for a hex digest,
/// `@DIGEST@` for a canonical `sha256:<hex>` digest, and
/// `@OPT_STR@` and `@OPT_OBJ@` for a string or an object that may also
/// be null; there being fields no fixture can fix (the host's lease and
/// budget, the build's version and schema digest, a download's size,
/// which differs by architecture). `@PLATFORM@` is the host's
/// `linux-<arch>` token. A mask never takes a null its name does not
/// allow, and each is still required to be present.
fn golden(
    name: &str,
    stdout: &str,
    suite: &Path,
    problems: &mut Vec<String>,
) -> Result<(), String> {
    let path = suite.join("golden").join(format!("{name}.json"));
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    // The platform token is the manifest's own spelling of the host.
    let text = text.replace("@PLATFORM@", &format!("linux-{}", host()?.arch));
    let want: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let got: serde_json::Value = match serde_json::from_str(stdout) {
        Ok(value) => value,
        Err(error) => {
            problems.push(format!("stdout is not JSON ({error}): {}", stdout.trim()));
            return Ok(());
        }
    };
    let found = &got["verdict"]["capabilities"];
    let mut differences = Vec::new();
    matches_golden("capabilities", &want, found, &mut differences);
    for difference in differences {
        problems.push(format!("golden {name}: {difference}"));
    }
    Ok(())
}

fn matches_golden(
    at: &str,
    want: &serde_json::Value,
    got: &serde_json::Value,
    differences: &mut Vec<String>,
) {
    use serde_json::Value;
    match (want, got) {
        // The masks: each states the type its field must have, and
        // only `@OPT_*@` takes null.
        (Value::String(word), got) if word.starts_with('@') && word.ends_with('@') => {
            let fits = match (word.as_str(), got) {
                ("@STR@", Value::String(text)) => !text.is_empty(),
                ("@OPT_STR@", Value::String(text)) => !text.is_empty(),
                ("@OPT_STR@" | "@OPT_OBJ@", Value::Null) => true,
                ("@OPT_OBJ@", Value::Object(_)) => true,
                ("@BOOL@", Value::Bool(_)) => true,
                ("@INT@", Value::Number(n)) => n.is_u64(),
                ("@SHA256@", Value::String(text)) => {
                    text.len() == 64 && text.chars().all(|c| c.is_ascii_hexdigit())
                }
                ("@DIGEST@", Value::String(text)) => {
                    text.strip_prefix("sha256:").is_some_and(|hex| {
                        hex.len() == 64
                            && hex
                                .chars()
                                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
                    })
                }
                _ => false,
            };
            if !fits {
                differences.push(format!("{at}: {got} does not fit {word}"));
            }
        }
        (Value::Object(want), Value::Object(got)) => {
            let wanted: Vec<&String> = want.keys().collect();
            let found: Vec<&String> = got.keys().collect();
            if wanted != found {
                differences.push(format!("{at}: keys {found:?}, expected {wanted:?}"));
                return;
            }
            for (key, value) in want {
                matches_golden(&format!("{at}.{key}"), value, &got[key], differences);
            }
        }
        (Value::Array(want), Value::Array(got)) => {
            if want.len() != got.len() {
                differences.push(format!(
                    "{at}: {} elements, expected {}",
                    got.len(),
                    want.len()
                ));
                return;
            }
            for (index, (w, g)) in want.iter().zip(got).enumerate() {
                matches_golden(&format!("{at}[{index}]"), w, g, differences);
            }
        }
        (want, got) if want == got => {}
        (want, got) => differences.push(format!("{at}: {got}, expected {want}")),
    }
}

/// A `hold=` point: `lock` holds `install.lock` exclusively, as a
/// second install would; `inuse:<kind>/<version>` holds a version's
/// in-use lock shared, as a run would, for the whole run.
fn hold(value: &str, scratch: &Scratch) -> Result<File, String> {
    let (kind, path) = match value.strip_prefix("inuse:") {
        Some(name) => {
            let (kind, version) = name
                .split_once('/')
                .ok_or_else(|| format!("hold={value}"))?;
            (
                "shared in-use",
                scratch
                    .root
                    .join(kind)
                    .join(format!("{version}.inuse.lock")),
            )
        }
        None if value == "lock" => ("exclusive install", scratch.root.join("install.lock")),
        None => return Err(format!("hold={value}")),
    };
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o644)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let operation = if kind == "exclusive install" {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    // SAFETY: a valid descriptor.
    if unsafe { libc::flock(file.as_raw_fd(), operation | libc::LOCK_NB) } != 0 {
        return Err(format!("flock {kind}: {}", std::io::Error::last_os_error()));
    }
    Ok(file)
}

/// The checks a `browsers prune` case ends with: its log, and the
/// scratch tree unchanged apart from what `gone=` and `partial=` name
/// and what an apply may add (see the suite's `expect.txt` header).
fn pruned(
    case: &Case,
    args: &[String],
    before: Option<&[(PathBuf, String)]>,
    scratch: &Scratch,
    problems: &mut Vec<String>,
) -> Result<(), String> {
    let logs: Vec<PathBuf> = fs::read_dir(&scratch.root)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| {
                    path.file_name()
                        .is_some_and(|name| name.to_string_lossy().starts_with("prune-"))
                })
                .collect()
        })
        .unwrap_or_default();
    match case.one("log") {
        Some("yes") if logs.is_empty() => {
            problems.push("no prune log was written".to_owned());
        }
        Some("no") if !logs.is_empty() => {
            problems.push("a prune log was written where log=no expected".to_owned());
        }
        _ => {}
    }
    // `event:<name>` must be the event of a whole ndjson line; any other
    // value is a substring.
    for want in case.all("log-has") {
        let carries = |text: &str| match want.strip_prefix("event:") {
            Some(event) => text.lines().any(|line| {
                serde_json::from_str::<serde_json::Value>(line)
                    .is_ok_and(|value| value["event"] == event)
            }),
            None => text.contains(want.as_str()),
        };
        if !logs
            .iter()
            .any(|log| fs::read_to_string(log).is_ok_and(|text| carries(&text)))
        {
            problems.push(format!("no prune log carries {want:?}"));
        }
    }
    for log in &logs {
        let text = fs::read_to_string(log).unwrap_or_default();
        let whole = text.ends_with('\n')
            && text
                .lines()
                .all(|line| serde_json::from_str::<serde_json::Value>(line).is_ok());
        if !whole {
            problems.push(format!("{} is not whole ndjson", log.display()));
        }
    }
    let Some(before) = before else {
        return Ok(());
    };
    let apply = args.iter().any(|word| word == "--apply");
    let logged = case.one("log") == Some("yes");
    let allowed = |rel: &Path| -> bool {
        let Ok(sub) = rel.strip_prefix("browsers") else {
            return false;
        };
        let name = sub.to_string_lossy();
        (apply || logged) && name.is_empty()
            || apply && name == "install.lock"
            || logged && {
                let stem = name
                    .strip_suffix(".ndjson")
                    .unwrap_or(&name)
                    .rsplit('/')
                    .next()
                    .unwrap_or("");
                stem.len() > "prune-".len()
                    && stem.starts_with("prune-")
                    && stem["prune-".len()..].chars().all(|c| c.is_ascii_digit())
            }
            || apply && name.ends_with(".inuse.lock")
    };
    // Snapshot entries are relative to the scratch directory.
    let root_rel = scratch
        .root
        .strip_prefix(&scratch.dir)
        .unwrap_or(&scratch.root)
        .to_path_buf();
    let gone: Vec<PathBuf> = case
        .all("gone")
        .iter()
        .map(|value| root_rel.join(value))
        .collect();
    let partial: Vec<PathBuf> = case
        .all("partial")
        .iter()
        .map(|value| root_rel.join(value))
        .collect();
    let vanished = |path: &Path| -> bool {
        gone.iter().any(|gone| path.starts_with(gone))
            || partial.iter().any(|partial| path.starts_with(partial))
    };
    // What an apply may add or touch is left out on both sides; every
    // other entry must be identical in kind and bytes.
    let kept = |list: &[(PathBuf, String)]| -> Vec<(PathBuf, String)> {
        list.iter()
            .filter(|(rel, _)| !allowed(rel) && !vanished(rel))
            .cloned()
            .collect()
    };
    let expected = kept(before);
    let found = kept(&snapshot(&scratch.dir));
    for entry in &expected {
        if !found.contains(entry) {
            problems.push(format!("{} changed or disappeared", entry.0.display()));
        }
    }
    for entry in &found {
        if !expected.contains(entry) {
            problems.push(format!("{} appeared or changed", entry.0.display()));
        }
    }
    Ok(())
}

/// A doctor case's listing-plus-sha256 diff: the scratch tree, install
/// root and ledger included, is byte-identical after the run. Under
/// `--launch` the ledger and the in-use locks may change, nothing else.
fn unchanged(
    before: &[(PathBuf, String)],
    after: &[(PathBuf, String)],
    launches: bool,
    problems: &mut Vec<String>,
) {
    let exempt = |rel: &Path| {
        launches && (rel.starts_with("ledger") || rel.to_string_lossy().ends_with(".inuse.lock"))
    };
    let keep = |list: &[(PathBuf, String)]| -> Vec<(PathBuf, String)> {
        list.iter()
            .filter(|(rel, _)| !exempt(rel))
            .cloned()
            .collect()
    };
    let (was, is) = (keep(before), keep(after));
    for entry in &was {
        if !is.contains(entry) {
            problems.push(format!("{} changed or disappeared", entry.0.display()));
        }
    }
    for entry in &is {
        if !was.contains(entry) {
            problems.push(format!("{} appeared or changed", entry.0.display()));
        }
    }
}

/// Every path under `dir` with its kind and bytes (or link target), in
/// sorted order; nothing is followed.
fn snapshot(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(at) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&at) else {
            continue;
        };
        let rel = at.strip_prefix(dir).unwrap_or(&at).to_path_buf();
        if rel.as_os_str().is_empty() {
            // The scratch root itself is not an entry, but its contents are.
            if let Ok(entries) = fs::read_dir(&at) {
                stack.extend(entries.filter_map(Result::ok).map(|e| e.path()));
            }
        } else if meta.file_type().is_symlink() {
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
            let mut bytes = Vec::new();
            let what = File::open(&at)
                .and_then(|mut f| f.read_to_end(&mut bytes))
                .map(|_| hex(&Sha256::digest(&bytes)))
                .unwrap_or_else(|e| format!("unreadable: {e}"));
            out.push((rel, what));
        }
    }
    out.sort();
    out
}

/// Undo every `immutable=` seed so the scratch directory can go.
fn release_immutable(scratch: &Scratch) {
    let list = scratch.dir.join("immutable-paths");
    let Ok(text) = fs::read_to_string(&list) else {
        return;
    };
    for path in text.lines().filter(|line| !line.is_empty()) {
        let _ = Command::new("/usr/bin/chattr")
            .arg("-i")
            .arg(path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = fs::remove_file(&list);
}

/// The artifact a case hands over with `--artifact`, made from the
/// case's last (selected) entry; the forms are listed in the suite's
/// `expect.txt` header.
fn hand(form: &str, pins: &[Pinned], scratch: &Scratch) -> Result<PathBuf, String> {
    let dir = scratch.dir.join("handed");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    if form == "foreign" {
        let path = dir.join("artifact.bin");
        fs::write(&path, b"foreign\n").map_err(|e| e.to_string())?;
        return Ok(path);
    }
    let pin = pins
        .last()
        .ok_or_else(|| format!("artifact={form} needs an entry"))?;
    let name = pin
        .artifact
        .file_name()
        .ok_or("an artifact without a file name")?;
    let path = dir.join(name);
    let write = |bytes: &[u8]| fs::write(&path, bytes).map_err(|e| e.to_string());
    match form {
        "pinned" => write(&pin.bytes)?,
        "short" => write(&pin.bytes[..pin.bytes.len() / 2])?,
        "missing" => {}
        "symlink" => {
            let target = dir.join("pinned-copy");
            fs::write(&target, &pin.bytes).map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(&target, &path).map_err(|e| e.to_string())?;
        }
        "dir" => fs::create_dir(&path).map_err(|e| e.to_string())?,
        other => return Err(format!("artifact={other}")),
    }
    Ok(path)
}

/// Point every pin's url at a path that does not exist, so an install
/// that succeeds provably never read it.
fn never_fetched(pins: &mut [Pinned], scratch: &Scratch) -> Result<(), String> {
    for pin in pins {
        let name = pin
            .artifact
            .file_name()
            .ok_or("an artifact without a file name")?;
        let path = scratch
            .dir
            .join("never-fetched")
            .join(format!("{}-{}", pin.kind, pin.version))
            .join(name);
        pin.url = format!("file://{}", path.display());
    }
    Ok(())
}

/// `recorded-url=kind/version`: the install recorded the manifest pin's
/// url, whatever the bytes came from.
fn recorded_url(
    value: &str,
    scratch: &Scratch,
    pins: &[Pinned],
    problems: &mut Vec<String>,
) -> Result<(), String> {
    let (kind, version) = value
        .split_once('/')
        .ok_or_else(|| format!("recorded-url={value}"))?;
    let pin = pins
        .iter()
        .find(|p| p.kind == kind && p.version == version)
        .ok_or_else(|| format!("recorded-url={value} names no entry"))?;
    match read_info(&scratch.root.join(value)) {
        Ok(info) if info["url"] == pin.url.as_str() => {}
        Ok(info) => problems.push(format!(
            "{value}: INSTALL_INFO url {}, the manifest pins {}",
            info["url"], pin.url
        )),
        Err(why) => problems.push(format!("{value}: {why}")),
    }
    Ok(())
}

/// Build each entry's artifact and its pin; the modifiers are listed in
/// the suite's `expect.txt` header.
fn pins(case: &Case, suite: &Path, scratch: &Scratch, host: &Host) -> Result<Vec<Pinned>, String> {
    let mut pins = Vec::new();
    for value in case.all("entry") {
        let parts: Vec<&str> = value.split('/').collect();
        let (kind, version, spec, modifier) = match parts.as_slice() {
            [k, v, s] => (*k, *v, *s, None),
            [k, v, s, m] => (*k, *v, *s, Some((*m).to_owned())),
            _ => return Err(format!("entry={value} is not kind/version/spec[/modifier]")),
        };
        let other = modifier.as_deref() == Some("other-arch");
        let (arch, cft, lp) = if other {
            (host.other_arch, host.other_cft, host.other_lightpanda)
        } else {
            (host.arch, host.cft, host.lightpanda)
        };
        let name = match kind {
            "chromium" => format!("chrome-{cft}.zip"),
            "headless-shell" => format!("chrome-headless-shell-{cft}.zip"),
            "lightpanda" => format!("lightpanda-{lp}-linux"),
            "firefox" => format!("firefox-ubuntu-24.04{}.zip", playwright_platform(arch)),
            "webkit" => format!("webkit-ubuntu-24.04{}.zip", playwright_platform(arch)),
            other => return Err(format!("entry kind {other}")),
        };
        let bytes = archive::build(
            &suite.join("archives").join(format!("{spec}.spec")),
            &[("VERSION", version), ("PLATFORM", cft)],
        )?;
        let dir = scratch
            .dir
            .join("artifacts")
            .join(format!("{kind}-{version}"));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let artifact = dir.join(&name);
        let mut sha256 = hex(&Sha256::digest(&bytes));
        let size = bytes.len() as u64;
        match modifier.as_deref() {
            None | Some("other-arch") => fs::write(&artifact, &bytes).map_err(|e| e.to_string())?,
            Some("sha") => {
                let mut other = bytes.clone();
                other.push(b'\n');
                sha256 = hex(&Sha256::digest(&other));
                fs::write(&artifact, &bytes).map_err(|e| e.to_string())?;
            }
            Some("short") => {
                fs::write(&artifact, &bytes[..bytes.len() / 2]).map_err(|e| e.to_string())?;
            }
            Some("missing") => {}
            Some("fifo") => {
                let path = std::ffi::CString::new(artifact.to_string_lossy().as_bytes())
                    .map_err(|e| e.to_string())?;
                // SAFETY: a valid NUL-terminated path.
                if unsafe { libc::mkfifo(path.as_ptr(), 0o600) } != 0 {
                    return Err(format!("mkfifo: {}", std::io::Error::last_os_error()));
                }
            }
            Some(other) => return Err(format!("entry modifier {other}")),
        }
        pins.push(Pinned {
            kind: kind.to_owned(),
            version: version.to_owned(),
            arch: arch.to_owned(),
            url: format!("file://{}", artifact.display()),
            artifact,
            sha256,
            size,
            bytes,
            modifier,
        });
    }
    Ok(pins)
}

/// The local manifest in the canonical form the binary requires.
fn manifest(pins: &[Pinned]) -> Result<String, String> {
    let mut sorted: Vec<&Pinned> = pins.iter().collect();
    let key = |p: &Pinned| -> Result<(u8, u8, Vec<u64>), String> {
        let kind = match p.kind.as_str() {
            "chromium" => 0,
            "headless-shell" => 1,
            "lightpanda" => 2,
            "firefox" => 3,
            "webkit" => 4,
            other => return Err(format!("manifest kind {other}")),
        };
        let arch = u8::from(p.arch != "arm64");
        let version = p
            .version
            .split('.')
            .map(|c| c.parse::<u64>().map_err(|e| format!("{}: {e}", p.version)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((kind, arch, version))
    };
    for p in &sorted {
        key(p)?;
    }
    sorted.sort_by_key(|p| key(p).unwrap_or_default());
    let q = |s: &str| serde_json::to_string(s).unwrap_or_default();
    let mut out = String::from("{\n  \"schemaVersion\": 1,\n  \"provenance\": {\n");
    let fields = [
        "built",
        "chromium_source",
        "chromium_sha256",
        "chromium_linux_arm64",
        "chromium_playwright_cdn",
        "headless_shell_source",
        "lightpanda_source",
        "lightpanda_sha256",
        "firefox_source",
        "webkit_source",
        "playwright_sha256",
        "webkit_macos",
    ];
    for (i, field) in fields.iter().enumerate() {
        let value = if *field == "built" {
            "2026-01-01"
        } else {
            "fixture"
        };
        let comma = if i + 1 == fields.len() { "" } else { "," };
        out.push_str(&format!("    \"{field}\": {}{comma}\n", q(value)));
    }
    out.push_str("  },\n  \"entries\": [\n");
    for (i, p) in sorted.iter().enumerate() {
        let mut lines = vec![
            format!("\"kind\": {}", q(&p.kind)),
            "\"os\": \"linux\"".to_owned(),
            format!("\"arch\": {}", q(&p.arch)),
            format!("\"version\": {}", q(&p.version)),
        ];
        if matches!(p.kind.as_str(), "chromium" | "headless-shell") {
            lines.push("\"revision\": \"1\"".to_owned());
        }
        lines.push(format!("\"url\": {}", q(&p.url)));
        lines.push(format!("\"sha256\": {}", q(&p.sha256)));
        lines.push(format!("\"size\": {}", p.size));
        if matches!(p.kind.as_str(), "chromium" | "headless-shell") {
            lines.push("\"branding\": \"google\"".to_owned());
        }
        out.push_str("    {\n");
        for (j, line) in lines.iter().enumerate() {
            let comma = if j + 1 == lines.len() { "" } else { "," };
            out.push_str(&format!("      {line}{comma}\n"));
        }
        out.push_str(if i + 1 == sorted.len() {
            "    }\n"
        } else {
            "    },\n"
        });
    }
    out.push_str("  ]\n}\n");
    Ok(out)
}

/// The child's environment: empty apart from what the case names.
fn environment(
    case: &Case,
    scratch: &Scratch,
    suite: &Path,
) -> Result<Vec<(String, String)>, String> {
    let s = |p: &Path| p.to_string_lossy().into_owned();
    let path = match case.one("path-lightpanda") {
        // A lightpanda on PATH that leaves a mark if anything runs it.
        Some("yes") => {
            let bin = scratch.dir.join("pathbin");
            fs::create_dir_all(&bin).map_err(|e| e.to_string())?;
            let trap = bin.join("lightpanda");
            fs::write(
                &trap,
                format!(
                    "#!/bin/sh\ntouch {}\n",
                    scratch.dir.join("executed").display()
                ),
            )
            .map_err(|e| e.to_string())?;
            fs::set_permissions(&trap, fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
            format!("{}:/usr/bin:/bin", bin.display())
        }
        Some(other) => return Err(format!("path-lightpanda={other}")),
        None => "/usr/bin:/bin".to_owned(),
    };
    let ledger = match case.one("ledger") {
        // A regular file where the ledger root would be.
        Some("file") => {
            let file = scratch.dir.join("ledger-file");
            fs::write(&file, b"not a ledger\n").map_err(|e| e.to_string())?;
            file
        }
        Some(other) => return Err(format!("ledger={other}")),
        None => scratch.ledger.clone(),
    };
    let mut env = vec![
        ("PATH".to_owned(), path),
        ("HOME".to_owned(), s(&scratch.home)),
        ("TMPDIR".to_owned(), s(&scratch.tmp)),
        ("XDG_DATA_HOME".to_owned(), s(&scratch.data)),
        ("WEBPROBE_LEDGER".to_owned(), s(&ledger)),
        ("LANG".to_owned(), "C".to_owned()),
    ];
    let root = match case.one("root") {
        None => Some(s(&scratch.root)),
        Some("unset") => None,
        Some("relative") => Some("browsers".to_owned()),
        Some("dotdot") => Some(format!("{}/../browsers", scratch.dir.display())),
        Some("in-xdg-cache") => {
            let cache = scratch.dir.join("cache");
            env.push(("XDG_CACHE_HOME".to_owned(), s(&cache)));
            Some(s(&cache.join("ms-playwright").join("webprobe")))
        }
        Some("in-playwright") => {
            let cache = scratch.dir.join("pw");
            env.push(("PLAYWRIGHT_BROWSERS_PATH".to_owned(), s(&cache)));
            Some(s(&cache.join("webprobe")))
        }
        Some("alias-of-home-cache") => {
            // HOME/.cache is a symlink to a cache elsewhere, as on hosts
            // that relocate their cache; the root names the cache's
            // ms-playwright through a second alias.
            let real = scratch.dir.join("elsewhere");
            fs::create_dir_all(real.join("ms-playwright")).map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(&real, scratch.home.join(".cache"))
                .map_err(|e| e.to_string())?;
            let alias = scratch.dir.join("alias");
            std::os::unix::fs::symlink(real.join("ms-playwright"), &alias)
                .map_err(|e| e.to_string())?;
            Some(s(&alias.join("webprobe")))
        }
        Some(other) => return Err(format!("root={other}")),
    };
    if let Some(root) = root {
        env.push(("WEBPROBE_BROWSERS_HOME".to_owned(), root));
    }
    // A shared cache elsewhere, the install root left in place.
    if case.one("cache") == Some("playwright") {
        env.push((
            "PLAYWRIGHT_BROWSERS_PATH".to_owned(),
            s(&scratch.dir.join("pw")),
        ));
    }
    if let Some(value) = case.one("trust") {
        env.extend(trust(value, scratch, suite)?);
    }
    if let Some(shape) = case.one("relmap") {
        env.extend(relmap::stand_in(shape, &scratch.dir, suite, host()?.arch)?);
    }
    // `env=NAME=VALUE`: one more variable, with @SCRATCH@ spelled out.
    for pair in case.all("env") {
        let (name, value) = pair.split_once('=').ok_or_else(|| format!("env={pair}"))?;
        env.push((
            name.to_owned(),
            value.replace("@SCRATCH@", &scratch.dir.to_string_lossy()),
        ));
    }
    // `home=unset`: no HOME and no XDG_DATA_HOME, so with `root=unset`
    // the install root cannot be had at all.
    match case.one("home") {
        Some("unset") => env.retain(|(name, _)| name != "HOME" && name != "XDG_DATA_HOME"),
        Some(other) => return Err(format!("home={other}")),
        None => {}
    }
    Ok(env)
}

/// The trust store a case names through the OpenSSL variables, written
/// into the scratch directory. A store that holds a certificate comes
/// with an https proxy on a loopback port nothing listens on, so the
/// download that follows fails to connect and nothing is fetched.
fn trust(value: &str, scratch: &Scratch, suite: &Path) -> Result<Vec<(String, String)>, String> {
    let dir = scratch.dir.join("trust");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let s = |p: &Path| p.to_string_lossy().into_owned();
    let root = suite.join("trust").join("root.crt");
    let not_pem = |path: &Path| fs::write(path, b"not a certificate\n").map_err(|e| e.to_string());
    let unreachable = ("HTTPS_PROXY".to_owned(), "http://127.0.0.1:9".to_owned());
    Ok(match value {
        "file-missing" => vec![("SSL_CERT_FILE".to_owned(), s(&dir.join("missing.pem")))],
        "file-no-cert" => {
            let file = dir.join("empty.pem");
            not_pem(&file)?;
            vec![("SSL_CERT_FILE".to_owned(), s(&file))]
        }
        "dir-missing" => vec![("SSL_CERT_DIR".to_owned(), s(&dir.join("missing")))],
        "dir-no-cert" => {
            not_pem(&dir.join("readme.txt"))?;
            vec![("SSL_CERT_DIR".to_owned(), s(&dir))]
        }
        "file-pem" => {
            let file = dir.join("root.crt");
            fs::copy(&root, &file).map_err(|e| format!("{}: {e}", root.display()))?;
            vec![("SSL_CERT_FILE".to_owned(), s(&file)), unreachable]
        }
        "dir-pem" => {
            fs::copy(&root, dir.join("root.crt"))
                .map_err(|e| format!("{}: {e}", root.display()))?;
            not_pem(&dir.join("readme.txt"))?;
            vec![("SSL_CERT_DIR".to_owned(), s(&dir)), unreachable]
        }
        other => return Err(format!("trust={other}")),
    })
}

fn command(binary: &Path, args: &[String], env: &[(String, String)]) -> Command {
    let mut command = Command::new(binary);
    command.args(args).env_clear().stdin(Stdio::null());
    for (k, v) in env {
        command.env(k, v);
    }
    command
}

type Output = (Option<i32>, String, String);

fn plain(binary: &Path, args: &[String], env: &[(String, String)]) -> Result<Output, String> {
    let output = command(binary, args, env)
        .output()
        .map_err(|e| format!("spawn {}: {e}", binary.display()))?;
    Ok((
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

/// Run with the `fifo` artifact fed only a prefix; once the download
/// holds that prefix on disk, send the signal and keep the pipe open
/// until the child is gone.
fn signalled(
    binary: &Path,
    args: &[String],
    env: &[(String, String)],
    signal: &str,
    scratch: &Scratch,
    pins: &[Pinned],
) -> Result<Output, String> {
    let signal = match signal {
        "TERM" => libc::SIGTERM,
        "INT" => libc::SIGINT,
        other => return Err(format!("signal={other}")),
    };
    let held = pins
        .iter()
        .find(|p| p.modifier.as_deref() == Some("fifo"))
        .ok_or("a signal case needs a fifo entry")?;
    let mut child = command(binary, args, env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", binary.display()))?;
    // The write end opens once the child holds the read end; a child
    // that ends first fails the case instead of hanging it.
    let started = Instant::now();
    let mut writer = loop {
        match OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&held.artifact)
        {
            Ok(file) => break file,
            Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {}
            Err(e) => return Err(format!("{}: {e}", held.artifact.display())),
        }
        if child.try_wait().map_err(|e| e.to_string())?.is_some() || started.elapsed() > HOLD_LIMIT
        {
            let output = child.wait_with_output().map_err(|e| e.to_string())?;
            return Err(format!(
                "the download never opened its artifact; exit {:?}: {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let prefix = HELD_PREFIX.min(held.bytes.len() - 1);
    // SAFETY: a valid descriptor; clearing O_NONBLOCK makes the write
    // below an ordinary blocking one.
    unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETFL, 0) };
    writer
        .write_all(&held.bytes[..prefix])
        .map_err(|e| e.to_string())?;
    let landing = scratch
        .root
        .join(".staging")
        .join(format!("{}-{}", held.kind, held.version))
        .join("artifact");
    let started = Instant::now();
    loop {
        let size = fs::metadata(&landing).map(|m| m.len()).unwrap_or(0);
        if size >= prefix as u64 {
            break;
        }
        if started.elapsed() > HOLD_LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("the download never held {prefix} bytes"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // SAFETY: a live child's pid and a valid signal.
    unsafe { libc::kill(child.id() as i32, signal) };
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    drop(writer);
    Ok((
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

/// Setup before the case's own run: `install`, `tamper-binary`,
/// `tamper-info`, `current`, `version-dir` or `inuse`, each with its
/// value.
fn pre(
    step: &str,
    case: &Case,
    binary: &Path,
    scratch: &Scratch,
    env: &[(String, String)],
    pins: &[Pinned],
) -> Result<(), String> {
    let (action, value) = step.split_once(':').ok_or_else(|| format!("pre={step}"))?;
    match action {
        "install" => {
            let pin = pins
                .iter()
                .find(|p| p.version == value)
                .ok_or_else(|| format!("pre=install:{value} names no entry"))?;
            let kind = pin.kind.clone();
            let mut args = vec!["browsers".to_owned(), "install".to_owned()];
            args.extend(["--version".to_owned(), value.to_owned()]);
            if kind == "lightpanda" {
                args.push("--lightpanda".to_owned());
            }
            if kind == "headless-shell" {
                args.push("--variant".to_owned());
                args.push("headless-shell".to_owned());
            }
            if kind == "firefox" || kind == "webkit" {
                args.push("--engine".to_owned());
                args.push(kind);
            }
            args.extend([
                "--manifest-file".to_owned(),
                scratch.manifest.to_string_lossy().into_owned(),
            ]);
            // In an `artifact=` case no url is readable, so the setup
            // install is handed its pinned bytes as well.
            if case.one("artifact").is_some() {
                let dir = scratch.dir.join("handed-setup");
                fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                let path = dir.join(format!("{}-{}", pin.kind, pin.version));
                fs::write(&path, &pin.bytes).map_err(|e| e.to_string())?;
                args.extend(["--artifact".to_owned(), path.to_string_lossy().into_owned()]);
            }
            let output = plain(binary, &args, env)?;
            if output.0 != Some(0) {
                return Err(format!(
                    "{}: the setup install exited {:?}: {}",
                    case.name,
                    output.0,
                    output.2.trim()
                ));
            }
        }
        "tamper-binary" => {
            let dir = scratch.root.join(value);
            let info = read_info(&dir)?;
            let binary = dir.join(info["binary"].as_str().unwrap_or_default());
            let mut file = OpenOptions::new()
                .append(true)
                .open(&binary)
                .map_err(|e| format!("{}: {e}", binary.display()))?;
            file.write_all(b"\n# altered\n")
                .map_err(|e| e.to_string())?;
        }
        "tamper-info" => {
            let dir = scratch.root.join(value);
            let mut info = read_info(&dir)?;
            info["sha256"] = serde_json::Value::String("0".repeat(64));
            fs::write(dir.join("INSTALL_INFO"), info.to_string()).map_err(|e| e.to_string())?;
        }
        "current" => {
            let (kind, target) = value.split_once('/').ok_or_else(|| format!("pre={step}"))?;
            let link = scratch.root.join(kind).join("current");
            let _ = fs::remove_file(&link);
            fs::create_dir_all(scratch.root.join(kind)).map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(target, &link).map_err(|e| e.to_string())?;
        }
        "version-dir" => {
            fs::create_dir_all(scratch.root.join(value)).map_err(|e| e.to_string())?;
        }
        // Paths are install-root relative unless they carry the
        // `@SCRATCH@/` prefix.
        "makedirs" => {
            fs::create_dir_all(seed_path(scratch, value))
                .map_err(|e| format!("pre={step}: {e}"))?;
        }
        "link" => {
            let (rel, target) = value.split_once('=').ok_or_else(|| format!("pre={step}"))?;
            let link = seed_path(scratch, rel);
            if let Some(dir) = link.parent() {
                fs::create_dir_all(dir).map_err(|e| format!("pre={step}: {e}"))?;
            }
            let target = seed_path(scratch, target);
            std::os::unix::fs::symlink(&target, &link).map_err(|e| format!("pre={step}: {e}"))?;
        }
        "remove" => match fs::remove_dir_all(seed_path(scratch, value)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("pre={step}: {error}")),
        },
        "immutable" => {
            let path = seed_path(scratch, value);
            let status = Command::new("/usr/bin/chattr")
                .arg("+i")
                .arg(&path)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
                .map_err(|e| format!("chattr: {e}"))?;
            if !status.status.success() {
                return Err(format!(
                    "chattr +i {}: {}",
                    path.display(),
                    String::from_utf8_lossy(&status.stderr).trim()
                ));
            }
            let list = scratch.dir.join("immutable-paths");
            let mut text = fs::read_to_string(&list).unwrap_or_default();
            text.push_str(&format!("{}\n", path.display()));
            fs::write(&list, text).map_err(|e| e.to_string())?;
        }
        // An executable stand-in binary.
        "exe" => {
            let path = seed_path(scratch, value);
            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir).map_err(|e| format!("pre={step}: {e}"))?;
            }
            fs::write(&path, b"#!/bin/sh\nexit 0\n").map_err(|e| format!("pre={step}: {e}"))?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("pre={step}: {e}"))?;
        }
        // The in-use lock a run leaves beside a version it launched.
        "inuse" => {
            let lock = scratch.root.join(format!("{value}.inuse.lock"));
            fs::write(&lock, b"").map_err(|e| format!("{}: {e}", lock.display()))?;
        }
        other => return Err(format!("pre action {other}")),
    }
    Ok(())
}

/// A seed path: under the install root, or under the scratch
/// directory when it carries the `@SCRATCH@/` prefix.
fn seed_path(scratch: &Scratch, value: &str) -> PathBuf {
    match value.strip_prefix("@SCRATCH@/") {
        Some(rest) => scratch.dir.join(rest),
        None => scratch.root.join(value),
    }
}

fn read_info(dir: &Path) -> Result<serde_json::Value, String> {
    let text = fs::read_to_string(dir.join("INSTALL_INFO"))
        .map_err(|e| format!("{}/INSTALL_INFO: {e}", dir.display()))?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

/// The checks every case ends with, plus the ones it names:
/// `installed=kind/version` and `absent=kind/version` for version
/// directories, `current=kind/target` or `current=kind/none`.
fn after(case: &Case, scratch: &Scratch, problems: &mut Vec<String>) -> Result<(), String> {
    if scratch.data.exists() {
        problems.push("the default install root under XDG_DATA_HOME was created".to_owned());
    }
    if scratch.root.join(".staging").exists() {
        problems.push(".staging was left in the install root".to_owned());
    }
    for kind in [
        "chromium",
        "headless-shell",
        "lightpanda",
        "firefox",
        "webkit",
    ] {
        if fs::symlink_metadata(scratch.root.join(kind).join(".current.tmp")).is_ok() {
            problems.push(format!("{kind}/.current.tmp was left behind"));
        }
    }
    if scratch
        .tmp
        .read_dir()
        .map(|mut d| d.next().is_some())
        .unwrap_or(false)
    {
        problems.push("the case left files in TMPDIR".to_owned());
    }
    for value in case.all("installed") {
        let dir = scratch.root.join(value);
        match read_info(&dir) {
            Ok(info) => check_info(value, &dir, &info, scratch, problems)?,
            Err(why) => problems.push(format!("{value} is not installed: {why}")),
        }
    }
    for value in case.all("present") {
        if fs::symlink_metadata(scratch.root.join(value)).is_err() {
            problems.push(format!("{value} is gone but must stay"));
        }
    }
    for value in case.all("nofile") {
        let path = value.replace("@ROOT@", &scratch.root.to_string_lossy());
        if fs::symlink_metadata(&path).is_ok() {
            problems.push(format!("{path} was written"));
            let _ = fs::remove_file(&path);
        }
    }
    for value in case.all("absent") {
        if fs::symlink_metadata(scratch.root.join(value)).is_ok() {
            problems.push(format!("{value} exists but must not"));
        }
    }
    for value in case.all("gone") {
        if fs::symlink_metadata(scratch.root.join(value)).is_ok() {
            problems.push(format!("{value} was kept but the plan deleted it"));
        }
    }
    for value in case.all("current") {
        let (kind, want) = value
            .split_once('/')
            .ok_or_else(|| format!("current={value}"))?;
        let link = scratch.root.join(kind).join("current");
        match (fs::read_link(&link), want) {
            (Err(_), "none") => {}
            (Ok(target), "none") => {
                problems.push(format!("{kind}/current points at {}", target.display()));
            }
            (Ok(target), want) if target == Path::new(want) => {}
            (found, want) => problems.push(format!("{kind}/current is {found:?}, want {want}")),
        }
    }
    let records: Vec<String> = ["grants", "tickets"]
        .iter()
        .flat_map(|d| {
            fs::read_dir(scratch.ledger.join(d))
                .map(|e| {
                    e.filter_map(Result::ok)
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .filter(|n| n.ends_with(".json"))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        })
        .collect();
    if !records.is_empty() {
        problems.push(format!("the ledger still holds {}", records.join(", ")));
    }
    if case.all("hold").iter().any(|value| value == "lock")
        && !scratch.root.join("install.lock").exists()
    {
        problems.push("install.lock was unlinked".to_owned());
    }
    for value in case.all("hold") {
        if let Some(name) = value.strip_prefix("inuse:") {
            let lock = scratch.root.join(format!("{name}.inuse.lock"));
            if !lock.exists() {
                problems.push(format!("{} was unlinked", lock.display()));
            }
        }
    }
    Ok(())
}

/// An installed version's record names its pin, a leased probe, and a
/// binary that still hashes as recorded; the probe's grant was issued
/// by the case's ledger, released, and its lock kept.
fn check_info(
    value: &str,
    dir: &Path,
    info: &serde_json::Value,
    scratch: &Scratch,
    problems: &mut Vec<String>,
) -> Result<(), String> {
    let field = |k: &str| info.get(k).cloned().unwrap_or(serde_json::Value::Null);
    let keys = [
        "schemaVersion",
        "kind",
        "variant",
        "version",
        "revision",
        "platform",
        "url",
        "sha256",
        "size",
        "binary",
        "binary_sha256",
        "installed_at_ms",
        "branding",
        "policy_path",
        "probe_output",
        "probe_grant",
    ];
    let present = info.as_object().map(|m| m.len()).unwrap_or(0);
    if keys.iter().any(|k| info.get(*k).is_none()) || present != keys.len() {
        problems.push(format!(
            "{value}: INSTALL_INFO does not carry exactly its {} fields",
            keys.len()
        ));
    }
    let (kind, version) = value.split_once('/').unwrap_or_default();
    if field("kind") != kind || field("version") != version {
        problems.push(format!(
            "{value}: INSTALL_INFO names {} {}",
            field("kind"),
            field("version")
        ));
    }
    let (want_variant, want_policy) = match kind {
        "chromium" => (
            serde_json::json!("full"),
            serde_json::json!("/etc/opt/chrome_for_testing/policies/managed"),
        ),
        "headless-shell" => (
            serde_json::json!("headless-shell"),
            serde_json::json!("/etc/opt/chrome_for_testing/policies/managed"),
        ),
        _ => (serde_json::Value::Null, serde_json::Value::Null),
    };
    if field("variant") != want_variant || field("policy_path") != want_policy {
        problems.push(format!(
            "{value}: variant {} policy_path {}",
            field("variant"),
            field("policy_path")
        ));
    }
    let binary = dir.join(field("binary").as_str().unwrap_or_default());
    let mode = fs::symlink_metadata(&binary)
        .map(|m| m.permissions().mode())
        .unwrap_or(0);
    if mode & 0o111 == 0 {
        problems.push(format!("{value}: {} is not executable", binary.display()));
    }
    let mut bytes = Vec::new();
    File::open(&binary)
        .and_then(|mut f| f.read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if field("binary_sha256") != hex(&Sha256::digest(&bytes)).as_str() {
        problems.push(format!("{value}: binary_sha256 does not match the binary"));
    }
    let grant = field("probe_grant").as_str().unwrap_or_default().to_owned();
    let issued = fs::read_to_string(scratch.ledger.join("issued-ids")).unwrap_or_default();
    if grant.len() != 26 || !issued.contains(&grant) {
        problems.push(format!(
            "{value}: probe grant {grant:?} was not issued by the ledger"
        ));
    }
    if !scratch
        .ledger
        .join("grants")
        .join(format!("{grant}.lock"))
        .exists()
    {
        problems.push(format!("{value}: probe grant {grant} left no lock file"));
    }
    if !field("probe_output")
        .as_str()
        .unwrap_or_default()
        .contains(version)
    {
        problems.push(format!(
            "{value}: probe_output {} does not name {version}",
            field("probe_output")
        ));
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The carried library and the served source as `doctor` sees them: a
/// stand-in relmap that answers `tools path --json --library -
/// --no-install` as the serving relmap does and writes nothing, and the
/// check that `webprobe relmap-library` pins exactly what the committed
/// manifest pins.
mod relmap {
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use sha2::{Digest, Sha256};

    /// The committed manifest, relative to the suite directory.
    const MANIFEST: &str = "../../../tools/webprobe/browsers.manifest.json";

    fn committed(suite: &Path) -> Result<serde_json::Value, String> {
        let path = suite.join(MANIFEST);
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The carried library's tool for a manifest kind, stated here apart
    /// from webprobe's own table so the two are compared, not shared.
    fn tool(kind: &str) -> Option<&'static str> {
        match kind {
            "chromium" => Some("chrome"),
            "headless-shell" => Some("headless-shell"),
            "lightpanda" => Some("lightpanda"),
            "firefox" => Some("firefox"),
            "webkit" => Some("webkit"),
            _ => None,
        }
    }

    /// One pin as the library states it or the manifest does: tool,
    /// version, os, arch, url, sha256 and size.
    type Pin = (String, String, String, String, String, String, u64);

    /// `library=committed`: every recipe of the printed library is a pin of
    /// the committed manifest, by url, sha256 and size, and every manifest
    /// pin is a recipe, but the macOS chromium builds, whose executable
    /// relmap cannot name, which the library must name as not served.
    pub(crate) fn library(
        stdout: &str,
        suite: &Path,
        problems: &mut Vec<String>,
    ) -> Result<(), String> {
        let manifest = committed(suite)?;
        let mut want: BTreeSet<Pin> = BTreeSet::new();
        let mut want_unserved: BTreeSet<String> = BTreeSet::new();
        for entry in manifest["entries"].as_array().into_iter().flatten() {
            let field = |key: &str| entry[key].as_str().unwrap_or_default().to_owned();
            let kind = field("kind");
            let Some(tool) = tool(&kind) else {
                problems.push(format!("the manifest pins the unknown kind {kind}"));
                continue;
            };
            if kind == "chromium" && field("os") == "macos" {
                want_unserved.insert(format!(
                    "{kind} {} for {}-{}",
                    field("version"),
                    field("os"),
                    field("arch")
                ));
                continue;
            }
            want.insert((
                tool.to_owned(),
                field("version"),
                field("os"),
                field("arch"),
                field("url"),
                field("sha256"),
                entry["size"].as_u64().unwrap_or_default(),
            ));
        }
        let (got, unserved) = parse(stdout)?;
        if !stdout.contains("profile webprobe-browsers layer=ecosystem {") {
            problems.push("the library is not the webprobe-browsers profile".to_owned());
        }
        for missing in want.difference(&got) {
            problems.push(format!("the library lacks the manifest's pin {missing:?}"));
        }
        for extra in got.difference(&want) {
            problems.push(format!(
                "the library pins {extra:?}, which the manifest does not"
            ));
        }
        if unserved != want_unserved {
            problems.push(format!(
                "the library names {unserved:?} as not served, expected {want_unserved:?}"
            ));
        }
        if want.is_empty() {
            problems.push("the manifest pins nothing: the comparison is vacuous".to_owned());
        }
        Ok(())
    }

    /// The recipes and the not-served notes of a printed library.
    fn parse(text: &str) -> Result<(BTreeSet<Pin>, BTreeSet<String>), String> {
        let mut pins = BTreeSet::new();
        let mut unserved = BTreeSet::new();
        let mut tool = String::new();
        let mut when: Option<(String, String, String)> = None;
        let mut fetch: Option<String> = None;
        let mut sha256: Option<String> = None;
        for line in text.lines().map(str::trim) {
            let quoted = |line: &str| line.split('"').nth(1).unwrap_or_default().to_owned();
            if let Some(rest) = line.strip_prefix("tool ") {
                tool = rest.trim_end_matches(" {").to_owned();
            } else if let Some(rest) = line.strip_prefix("// Not served: ") {
                let named = rest.split(", whose").next().unwrap_or_default();
                unserved.insert(named.to_owned());
            } else if line.starts_with("provide recipe when=") {
                let condition = quoted(line);
                let words: Vec<&str> = condition.split_whitespace().collect();
                let [
                    "version",
                    "=",
                    version,
                    "and",
                    "os",
                    os,
                    "and",
                    "arch",
                    arch,
                ] = words.as_slice()
                else {
                    return Err(format!("a recipe's condition {condition:?}"));
                };
                when = Some(((*version).to_owned(), (*os).to_owned(), (*arch).to_owned()));
            } else if line.starts_with("fetch ") {
                fetch = Some(quoted(line));
            } else if line.starts_with("sha256 ") {
                sha256 = Some(quoted(line));
            } else if let Some(bytes) = line.strip_prefix("bytes ") {
                let (Some((version, os, arch)), Some(url), Some(sha256)) =
                    (when.take(), fetch.take(), sha256.take())
                else {
                    return Err(format!("`bytes` outside a whole recipe in tool {tool}"));
                };
                let size = bytes.parse().map_err(|_| format!("bytes {bytes}"))?;
                pins.insert((tool.clone(), version, os, arch, url, sha256, size));
            }
        }
        Ok((pins, unserved))
    }

    /// `relmap=`: a stand-in relmap for `doctor`, named by `RELMAP_BIN`.
    /// `served` answers both classes' requests with a stand-in binary as
    /// the committed manifest's pin for the host; `installable` answers as
    /// relmap does for a build not yet in its store; `refused` exits 3 with
    /// a digest mismatch; `bin-missing` names no file. It refuses, exit 2,
    /// any request without `--no-install`, and writes nothing.
    pub(crate) fn stand_in(
        shape: &str,
        dir: &Path,
        suite: &Path,
        arch: &str,
    ) -> Result<Vec<(String, String)>, String> {
        let relmap = dir.join("relmap");
        fs::create_dir_all(&relmap).map_err(|e| e.to_string())?;
        let bin = relmap.join("relmap");
        let env = vec![("RELMAP_BIN".to_owned(), bin.to_string_lossy().into_owned())];
        if shape == "bin-missing" {
            return Ok(vec![(
                "RELMAP_BIN".to_owned(),
                relmap.join("nowhere").to_string_lossy().into_owned(),
            )]);
        }
        let manifest = committed(suite)?;
        // `served-install` and `refused-install` are `served` and
        // `refused` for `warm` too, which asks without `--no-install`
        // and so may have the build installed.
        let installs = shape.ends_with("-install");
        let shape = shape.strip_suffix("-install").unwrap_or(shape);
        let mut script = if installs {
            String::from("#!/bin/sh\nhit=0\nrc=0\n")
        } else {
            String::from(
                "#!/bin/sh\nhit=0\nrc=0\ncase \" $* \" in *\" --no-install \"*) ;; *) echo 'error: doctor \
                 installs' >&2; exit 2;; esac\n",
            )
        };
        for (kind, tool, name) in [
            ("chromium", "chrome", "chrome"),
            ("lightpanda", "lightpanda", "lightpanda"),
        ] {
            let entry = manifest["entries"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|e| e["kind"] == kind && e["os"] == "linux" && e["arch"] == arch)
                .ok_or_else(|| format!("the manifest pins no {kind} for linux-{arch}"))?;
            let request = format!("webprobe-browsers.{tool}");
            let served = relmap.join(name);
            let body = format!("#!/bin/sh\necho served {name}\n");
            fs::write(&served, &body).map_err(|e| e.to_string())?;
            fs::set_permissions(&served, fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
            let digest: String = Sha256::digest(body.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let hold = relmap.join(format!("{name}.hold"));
            fs::write(&hold, b"").map_err(|e| e.to_string())?;
            let (exit, record) = match shape {
                "served" => (
                    0,
                    serde_json::json!({
                        "type": "tool", "name": request, "request": request, "state": "ok",
                        "version": entry["version"], "chosen": "installed", "key": "fixture",
                        "library": {"name": "webprobe-browsers", "digest": "sha256:fixture"},
                        "prefix": relmap,
                        "bins": [{"name": name, "path": served, "sha256": digest}],
                        "fetches": [{
                            "url": entry["url"], "sha256": entry["sha256"],
                            "bytes": entry["size"], "origin": "pinned",
                        }],
                        "hold": hold,
                    }),
                ),
                "installable" => (
                    3,
                    serde_json::json!({
                        "type": "tool", "name": request, "request": request,
                        "state": "installable", "version": null, "bins": [], "fetches": [],
                        "hold": null, "cause": "not in the store (no-install)",
                    }),
                ),
                "refused" => (
                    3,
                    serde_json::json!({
                        "type": "tool", "name": request, "request": request,
                        "state": "tool-checksum-mismatch", "version": entry["version"],
                        "bins": [], "fetches": [], "hold": null,
                        "cause": "the download hashes to another sha256 than the one pinned",
                    }),
                ),
                other => return Err(format!("relmap={other}")),
            };
            let answer: PathBuf = relmap.join(format!("{tool}.json"));
            fs::write(
                &answer,
                format!("{{\"type\":\"header\",\"schema\":\"relmap-tools/1\"}}\n{record}\n"),
            )
            .map_err(|e| e.to_string())?;
            // Every request named is answered, as relmap does; the call
            // ends in exit 3 when any of them is withheld.
            script.push_str(&format!(
                "case \" $* \" in *\" {request} \"*) cat {}; hit=1; [ {exit} -eq 0 ] || rc={exit};; esac\n",
                answer.display()
            ));
        }
        script.push_str(
            "[ \"$hit\" = 1 ] && exit \"$rc\"\necho 'error: no such request' >&2\nexit 2\n",
        );
        fs::write(&bin, script).map_err(|e| e.to_string())?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        Ok(env)
    }
}
