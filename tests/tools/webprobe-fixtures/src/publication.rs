//! The publication cases: the schema as a consumer takes it. Each case
//! runs the built `webprobe` and, where a case says so, `kdlith`, as
//! two processes with nothing but a scratch directory between them.
//!
//! - `check=digest`: `schema --digest`, `schema --list` (both
//!   encodings), `webprobe --version --json`, `capabilities --format
//!   json`, the session's `hello`, and the digest `kdlith sources list`
//!   computes over a `schema --out` directory all state one digest and
//!   one version.
//! - `check=out`: `schema --out` writes exactly the files the
//!   repository's `schema/` holds, byte for byte, and `--list` names
//!   the same files.
//! - `check=refusals`: `schema` takes exactly one mode; `--out` never
//!   writes into a non-empty directory, over a file, or over an
//!   existing file, and leaves what stood there as it was.
//! - `check=repo-digest`: the digest of the repository's `schema/` is
//!   `schema --digest`; `mutate=extra-file` shows it can fail.
//! - `check=roundtrip`: `kdlith vet` compiles the written-out schema
//!   and vets documents under an unrelated project with
//!   `--source webprobe=DIR`: an accepted document is accepted and a
//!   refused one refused.
//! - `check=compat`: the compatibility corpus's every document is a
//!   case expecting exit 0 and no diagnostic, and every document the
//!   committed list names is still one.
//!
//! `kdlith` is the executable the fixtures action passes as `--kdlith`,
//! the tool the map provides; a run without it fails the case.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::manifest::{self, Case};
use crate::run::make_dir;

/// The category whose cases exercise the schema as published.
pub(crate) const CATEGORY: &str = "publication";

/// What the cases need from outside the suite.
pub(crate) struct Inputs<'a> {
    pub(crate) binary: &'a Path,
    /// The repository's `schema/` directory.
    pub(crate) schema: &'a Path,
}

/// The result of one child process.
struct Out {
    exit: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Run one publication case in `dir`.
pub(crate) fn one(
    inputs: &Inputs<'_>,
    suite: &Path,
    case: &Case,
    dir: &Path,
) -> Result<String, String> {
    make_dir(dir)?;
    let mut problems = Vec::new();
    let note = match case.option("check") {
        Some("digest") => digest(inputs, dir, &mut problems)?,
        Some("out") => out(inputs, dir, &mut problems)?,
        Some("refusals") => refusals(inputs, dir, &mut problems)?,
        Some("roundtrip") => roundtrip(inputs, suite, dir, &mut problems)?,
        Some("repo-digest") => repo_digest(inputs, case, dir, &mut problems)?,
        Some("compat") => compat(suite, case, &mut problems)?,
        Some(other) => return Err(format!("check={other} is not a publication check")),
        None => return Err("a publication case needs check=<name>".to_owned()),
    };
    if problems.is_empty() {
        Ok(note)
    } else {
        Err(problems.join("; "))
    }
}

/// The names of the `*.kdl` files directly in `dir`, sorted.
fn kdl_names(dir: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).map_err(|error| format!("{}: {error}", dir.display()))? {
        let entry = entry.map_err(|error| format!("{}: {error}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().is_ok_and(|kind| kind.is_file()) && name.ends_with(".kdl") {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// A fenced run of the built binary: an empty environment but for a
/// scratch home, state, ledger and temporary directory, as the vet
/// cases run it.
fn webprobe(inputs: &Inputs<'_>, dir: &Path, args: &[&str], stdin: &[u8]) -> Result<Out, String> {
    let scratch = dir.join("env");
    for name in ["home", "state", "tmp", "ledger"] {
        make_dir(&scratch.join(name))?;
    }
    let mut command = Command::new(inputs.binary);
    command
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .env("HOME", scratch.join("home"))
        .env("XDG_STATE_HOME", scratch.join("state"))
        .env("TMPDIR", scratch.join("tmp"))
        .env("WEBPROBE_LEDGER", scratch.join("ledger"));
    spawn(command, stdin)
}

/// The `kdlith` executable the map provides, given by `--kdlith`.
static KDLITH: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Record the `kdlith` executable the cases run.
pub(crate) fn use_kdlith(path: std::path::PathBuf) {
    let _ = KDLITH.set(path);
}

/// `kdlith`, the executable the map's tool resolves to. The `PATH` of
/// the run holds a shim that only works inside a map, so the cases are
/// given the executable itself.
fn kdlith(dir: &Path, cwd: &Path, args: &[&str]) -> Result<Out, String> {
    let found = KDLITH.get().ok_or_else(|| {
        "kdlith is not given: the fixtures action passes the tool the map provides as --kdlith"
            .to_owned()
    })?;
    make_dir(&dir.join("kdlith-home"))?;
    let mut command = Command::new(found);
    command
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .env("HOME", dir.join("kdlith-home"));
    spawn(command, b"")
}

fn spawn(mut command: Command, stdin: &[u8]) -> Result<Out, String> {
    use std::io::Write;
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{:?}: {error}", command.get_program()))?;
    if let Some(mut pipe) = child.stdin.take() {
        // A child that exits without reading closes the pipe: not a
        // failure of the case.
        let _ = pipe.write_all(stdin);
    }
    let output = child
        .wait_with_output()
        .map_err(|error| format!("{:?}: {error}", command.get_program()))?;
    Ok(Out {
        exit: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn json(text: &str, what: &str) -> Result<Value, String> {
    serde_json::from_str(text.trim()).map_err(|error| format!("{what} is not JSON ({error})"))
}

fn is_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn digest(inputs: &Inputs<'_>, dir: &Path, problems: &mut Vec<String>) -> Result<String, String> {
    let first = webprobe(inputs, dir, &["schema", "--digest"], b"")?;
    let want = first.stdout.trim().to_owned();
    if first.exit != Some(0) || !is_digest(&want) || first.stdout != format!("{want}\n") {
        return Err(format!(
            "schema --digest: exit {:?}, stdout {:?}",
            first.exit, first.stdout
        ));
    }

    // The version and the files, as `--list` states them.
    let listed = webprobe(inputs, dir, &["schema", "--list", "--json"], b"")?;
    let listed = json(&listed.stdout, "schema --list --json")?;
    let version = listed["schema_version"].as_u64();
    if version.is_none_or(|version| version == 0) {
        problems.push(format!(
            "schema_version {:?} is not a version",
            listed["schema_version"]
        ));
    }
    let version = version.unwrap_or(0);
    expect(
        problems,
        "schema --list --json schema_digest",
        &listed["schema_digest"],
        &want,
    );
    let names: Vec<String> = listed["files"]
        .as_array()
        .map(|files| {
            files
                .iter()
                .filter_map(|file| file["name"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let text = webprobe(inputs, dir, &["schema", "--list"], b"")?;
    let mut lines = text.stdout.lines();
    let head = format!("schema webprobe version {version} digest {want}");
    if lines.next() != Some(head.as_str()) {
        problems.push(format!(
            "schema --list opens {:?}, expected {head:?}",
            text.stdout.lines().next()
        ));
    }
    if lines.map(str::to_owned).collect::<Vec<_>>() != names {
        problems.push("schema --list names other files than --list --json".to_owned());
    }
    let digest_json = webprobe(inputs, dir, &["schema", "--digest", "--json"], b"")?;
    let digest_json = json(&digest_json.stdout, "schema --digest --json")?;
    expect(
        problems,
        "schema --digest --json schema_digest",
        &digest_json["schema_digest"],
        &want,
    );
    if digest_json.get("files").is_some() {
        problems.push("schema --digest --json lists files".to_owned());
    }

    // `--version --json`, in either order.
    for args in [["--version", "--json"], ["--json", "-V"]] {
        let said = webprobe(inputs, dir, &args, b"")?;
        let said = json(&said.stdout, "--version --json")?;
        expect(
            problems,
            "--version --json schema_digest",
            &said["schema_digest"],
            &want,
        );
        if said["schema_version"].as_u64() != Some(version) {
            problems.push(format!(
                "--version --json schema_version {}",
                said["schema_version"]
            ));
        }
        if said["webprobe"].as_str().is_none_or(str::is_empty) {
            problems.push("--version --json names no webprobe version".to_owned());
        }
    }

    // `capabilities`.
    let caps = webprobe(inputs, dir, &["capabilities", "--format", "json"], b"")?;
    if caps.exit != Some(0) {
        problems.push(format!(
            "capabilities exit {:?}: {}",
            caps.exit,
            caps.stderr.trim()
        ));
    }
    let caps = json(&caps.stdout, "capabilities --format json")?;
    let caps = &caps["verdict"]["capabilities"];
    expect(
        problems,
        "capabilities schema_digest",
        &caps["schema_digest"],
        &want,
    );
    if caps["schema_version"].as_u64() != Some(version) {
        problems.push(format!(
            "capabilities schema_version {}",
            caps["schema_version"]
        ));
    }

    // The session's `hello`, written before any command is read.
    let hello = webprobe(inputs, dir, &["session"], b"")?;
    let hello = hello
        .stdout
        .lines()
        .next()
        .ok_or_else(|| format!("session wrote nothing: {}", hello.stderr.trim()))?;
    let hello = json(hello, "the session's first line")?;
    if hello["type"] != "hello" {
        problems.push(format!("the session's first event is {}", hello["type"]));
    }
    expect(problems, "hello schema", &hello["schema"], &want);
    if hello["schema_version"].as_u64() != Some(version) {
        problems.push(format!("hello schema_version {}", hello["schema_version"]));
    }

    // The digest kdlith computes over the written-out files.
    let written = dir.join("written");
    let made = webprobe(
        inputs,
        dir,
        &["schema", "--out", &written.to_string_lossy()],
        b"",
    )?;
    if made.exit != Some(0) {
        return Err(format!(
            "schema --out exit {:?}: {}",
            made.exit,
            made.stderr.trim()
        ));
    }
    let manifest = dir.join("sources.kdl");
    fs::write(
        &manifest,
        "sources {\n    source webprobe dir=\"written\"\n}\n",
    )
    .map_err(|error| error.to_string())?;
    let sources = kdlith(dir, dir, &["sources", "list", "--sources", "sources.kdl"])?;
    if sources.exit != Some(0) {
        return Err(format!(
            "kdlith sources list exit {:?}: {}",
            sources.exit,
            sources.stderr.trim()
        ));
    }
    let sources = json(
        sources.stdout.lines().next().unwrap_or(""),
        "kdlith sources list",
    )?;
    expect(
        problems,
        "kdlith sources list digest",
        &sources["digest"],
        &want,
    );
    Ok(format!("  {want} at version {version}"))
}

/// The digest `kdlith sources list` states for the directory `at`.
fn tree_digest(dir: &Path, at: &Path) -> Result<String, String> {
    let manifest = dir.join("tree.kdl");
    fs::write(
        &manifest,
        format!("sources {{\n    source tree dir=\"{}\"\n}}\n", at.display()),
    )
    .map_err(|error| error.to_string())?;
    let listed = kdlith(dir, dir, &["sources", "list", "--sources", "tree.kdl"])?;
    if listed.exit != Some(0) {
        return Err(format!(
            "kdlith sources list {}: exit {:?}: {}",
            at.display(),
            listed.exit,
            listed.stderr.trim()
        ));
    }
    let listed = json(
        listed.stdout.lines().next().unwrap_or(""),
        "kdlith sources list",
    )?;
    listed["digest"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "kdlith sources list prints no digest".to_owned())
}

/// The repository's own `schema/` directory is the tree loam pins by
/// digest, so its digest must be the one `schema --digest` states: the
/// directory holds exactly the published files and nothing else.
/// `mutate=extra-file` runs the same comparison over a copy of the
/// directory with one more file, and passes only when the digests
/// differ, which shows the check can fail.
fn repo_digest(
    inputs: &Inputs<'_>,
    case: &Case,
    dir: &Path,
    problems: &mut Vec<String>,
) -> Result<String, String> {
    let want = webprobe(inputs, dir, &["schema", "--digest"], b"")?;
    let want = want.stdout.trim().to_owned();
    if !is_digest(&want) {
        return Err(format!("schema --digest prints {want:?}"));
    }
    match case.option("mutate") {
        None => {
            let got = tree_digest(dir, inputs.schema)?;
            expect(
                problems,
                "the digest of schema/",
                &Value::String(got),
                &want,
            );
        }
        Some("extra-file") => {
            let copy = dir.join("schema-copy");
            make_dir(&copy)?;
            for entry in fs::read_dir(inputs.schema).map_err(|error| error.to_string())? {
                let entry = entry.map_err(|error| error.to_string())?;
                if entry.file_type().is_ok_and(|kind| kind.is_file()) {
                    fs::copy(entry.path(), copy.join(entry.file_name()))
                        .map_err(|error| error.to_string())?;
                }
            }
            fs::write(copy.join("NOTES.md"), "not a published file\n")
                .map_err(|error| error.to_string())?;
            if tree_digest(dir, &copy)? == want {
                problems.push("an extra file in schema/ does not move its digest".to_owned());
            }
        }
        Some(other) => return Err(format!("mutate={other} is not `extra-file`")),
    }
    Ok(format!("  schema/ is {want}"))
}

fn expect(problems: &mut Vec<String>, what: &str, got: &Value, want: &str) {
    if got.as_str() != Some(want) {
        problems.push(format!("{what} is {got}, expected {want:?}"));
    }
}

fn out(inputs: &Inputs<'_>, dir: &Path, problems: &mut Vec<String>) -> Result<String, String> {
    let written = dir.join("written");
    let made = webprobe(
        inputs,
        dir,
        &["schema", "--out", &written.to_string_lossy()],
        b"",
    )?;
    if made.exit != Some(0) {
        return Err(format!(
            "schema --out exit {:?}: {}",
            made.exit,
            made.stderr.trim()
        ));
    }
    let repo = kdl_names(inputs.schema)?;
    let wrote = kdl_names(&written)?;
    if wrote != repo {
        problems.push(format!(
            "--out wrote {wrote:?}, the repository's schema/ holds {repo:?}"
        ));
    }
    let entries = fs::read_dir(&written)
        .map_err(|error| error.to_string())?
        .count();
    if entries != wrote.len() {
        problems.push(format!(
            "--out wrote {entries} entries, {} of them files",
            wrote.len()
        ));
    }
    for name in &repo {
        let have = fs::read(written.join(name)).map_err(|error| format!("{name}: {error}"))?;
        let want =
            fs::read(inputs.schema.join(name)).map_err(|error| format!("{name}: {error}"))?;
        if have != want {
            problems.push(format!("{name} differs from schema/{name}"));
        }
    }
    let listed = webprobe(inputs, dir, &["schema", "--list"], b"")?;
    let mut names: Vec<String> = listed.stdout.lines().skip(1).map(str::to_owned).collect();
    names.sort();
    if names != repo {
        problems.push(format!(
            "--list names {names:?}, the repository's schema/ holds {repo:?}"
        ));
    }
    // An empty directory that exists is written into.
    let empty = dir.join("empty");
    make_dir(&empty)?;
    let again = webprobe(
        inputs,
        dir,
        &["schema", "--out", &empty.to_string_lossy()],
        b"",
    )?;
    if again.exit != Some(0) || kdl_names(&empty)? != repo {
        problems.push(format!(
            "--out into an empty directory: exit {:?}",
            again.exit
        ));
    }
    Ok(format!("  {} files", repo.len()))
}

fn refusals(inputs: &Inputs<'_>, dir: &Path, problems: &mut Vec<String>) -> Result<String, String> {
    let mut judge = |what: &str, args: &[&str], want: i32, stderr: &str| -> Result<(), String> {
        let ran = webprobe(inputs, dir, args, b"")?;
        if ran.exit != Some(want) {
            problems.push(format!("{what}: exit {:?}, expected {want}", ran.exit));
        }
        if !ran.stderr.contains(stderr) {
            problems.push(format!(
                "{what}: stderr {:?} lacks {stderr:?}",
                ran.stderr.trim()
            ));
        }
        if !ran.stdout.is_empty() {
            problems.push(format!("{what}: stdout {:?}, expected none", ran.stdout));
        }
        Ok(())
    };
    // One mode, and only one.
    judge("no mode", &["schema"], 6, "required")?;
    judge(
        "two modes",
        &["schema", "--list", "--digest"],
        6,
        "cannot be used",
    )?;
    judge(
        "--out and --digest",
        &["schema", "--out", "x", "--digest"],
        6,
        "cannot be used",
    )?;

    // A directory that holds anything is not written into.
    let full = dir.join("full");
    make_dir(&full)?;
    fs::write(full.join("keep.txt"), b"mine\n").map_err(|error| error.to_string())?;
    let full_arg = full.to_string_lossy().into_owned();
    judge(
        "a non-empty directory",
        &["schema", "--out", &full_arg],
        6,
        "not empty",
    )?;
    // A directory that holds only a would-be schema file is not empty.
    let clash = dir.join("clash");
    make_dir(&clash)?;
    fs::write(clash.join("webprobe.kdl"), b"// mine\n").map_err(|error| error.to_string())?;
    let clash_arg = clash.to_string_lossy().into_owned();
    judge(
        "a directory holding a schema file",
        &["schema", "--out", &clash_arg],
        6,
        "not empty",
    )?;
    // A path that is a file is not a directory.
    let file = dir.join("file");
    fs::write(&file, b"mine\n").map_err(|error| error.to_string())?;
    let file_arg = file.to_string_lossy().into_owned();
    judge(
        "a file",
        &["schema", "--out", &file_arg],
        6,
        "not a directory",
    )?;
    // Nothing that stood there was changed or added to.
    let held = |path: &Path| fs::read(path).ok();
    if held(&full.join("keep.txt")).as_deref() != Some(b"mine\n".as_slice())
        || fs::read_dir(&full)
            .map_err(|error| error.to_string())?
            .count()
            != 1
    {
        problems.push("the refused non-empty directory changed".to_owned());
    }
    if held(&clash.join("webprobe.kdl")).as_deref() != Some(b"// mine\n".as_slice())
        || fs::read_dir(&clash)
            .map_err(|error| error.to_string())?
            .count()
            != 1
    {
        problems.push("the refused directory holding a schema file changed".to_owned());
    }
    if held(&file).as_deref() != Some(b"mine\n".as_slice()) {
        problems.push("the refused file changed".to_owned());
    }
    Ok("  six refusals".to_owned())
}

fn roundtrip(
    inputs: &Inputs<'_>,
    suite: &Path,
    dir: &Path,
    problems: &mut Vec<String>,
) -> Result<String, String> {
    let written = dir.join("written");
    let made = webprobe(
        inputs,
        dir,
        &["schema", "--out", &written.to_string_lossy()],
        b"",
    )?;
    if made.exit != Some(0) {
        return Err(format!(
            "schema --out exit {:?}: {}",
            made.exit,
            made.stderr.trim()
        ));
    }
    let version = webprobe(inputs, dir, &["schema", "--digest", "--json"], b"")
        .and_then(|out| json(&out.stdout, "schema --digest --json"))?["schema_version"]
        .as_u64()
        .unwrap_or(0);
    // An unrelated project: its own directory, with documents of its own.
    let project = dir.join("project");
    make_dir(&project)?;
    let accepted = project.join("accepted.kdl");
    fs::copy(suite.join("accept").join("minimal.kdl"), &accepted)
        .map_err(|error| format!("accept/minimal.kdl: {error}"))?;
    fs::write(
        project.join("refused.kdl"),
        "probe \"x\" {\n    no-such-node\n}\n",
    )
    .map_err(|error| error.to_string())?;
    let entry = written.join("webprobe.kdl").to_string_lossy().into_owned();
    let source = format!("webprobe={}", written.display());

    let schema = kdlith(
        dir,
        &project,
        &["vet", "schema", &entry, "--source", &source],
    )?;
    if schema.exit != Some(0) {
        problems.push(format!(
            "kdlith vet schema: exit {:?}: {}",
            schema.exit,
            schema.stderr.trim()
        ));
    }
    if !schema
        .stdout
        .contains(&format!("schema webprobe version {version}"))
    {
        problems.push(format!(
            "kdlith vet schema says {:?}, not version {version}",
            schema.stdout.trim()
        ));
    }
    let good = kdlith(
        dir,
        &project,
        &[
            "vet",
            "data",
            "--schema",
            &entry,
            "--source",
            &source,
            "accepted.kdl",
        ],
    )?;
    if good.exit != Some(0) {
        problems.push(format!(
            "kdlith vet data on a good document: exit {:?}: {}",
            good.exit,
            good.stderr.trim()
        ));
    }
    let bad = kdlith(
        dir,
        &project,
        &[
            "vet",
            "data",
            "--schema",
            &entry,
            "--source",
            &source,
            "refused.kdl",
        ],
    )?;
    if bad.exit == Some(0) || !bad.stderr.contains("KDLITH-BND001") {
        problems.push(format!(
            "kdlith vet data on a bad document: exit {:?}: {}",
            bad.exit,
            bad.stderr.trim()
        ));
    }
    Ok(format!("  version {version}"))
}

fn compat(suite: &Path, case: &Case, problems: &mut Vec<String>) -> Result<String, String> {
    let corpus = suite.join(manifest::COMPAT_CATEGORY);
    let cases = manifest::cases(suite)?;
    let rows: Vec<&Case> = cases
        .iter()
        .filter(|row| row.category == manifest::COMPAT_CATEGORY)
        .collect();
    for row in &rows {
        if row.exit != 0 || !row.codes.is_empty() {
            problems.push(format!(
                "{}: expects exit {} with {:?}",
                row.name, row.exit, row.codes
            ));
        }
        for option in ["defect", "doc", "args", "verb", "signal", "fault"] {
            if row.option(option).is_some() {
                problems.push(format!(
                    "{}: a compatibility document takes no {option}=",
                    row.name
                ));
            }
        }
    }
    // The documents the committed list names are all still there.
    let list = suite
        .join(&case.category)
        .join(case.option("doc").unwrap_or(&case.id));
    let text = fs::read_to_string(&list).map_err(|error| format!("{}: {error}", list.display()))?;
    let held: BTreeSet<&str> = rows.iter().map(|row| row.id.as_str()).collect();
    let mut named = 0;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        named += 1;
        if !held.contains(line) {
            problems.push(format!(
                "{line} is named by the corpus's list and is no longer a document of it"
            ));
        } else if !corpus.join(line).is_file() {
            problems.push(format!("{line} is a case without its document"));
        }
    }
    if named == 0 {
        problems.push("the committed list names no document".to_owned());
    }
    Ok(format!("  {} documents, {named} named", rows.len()))
}
