//! The session wire contract: the JSON Schema committed at
//! `contracts/webprobe-session-1.schema.json` against every line of
//! every session fixture, browser-free.
//!
//! Each session fixture directory (the drive suite's
//! `tests/fixtures/session` and the vet suite's `session` category)
//! holds a `contract.txt` beside its streams: one row per `*.ndjson`
//! file saying what `#/$defs/in` must make of each line, `valid` (every
//! line) or `invalid=<n>,…` (those lines refused, every other line
//! accepted), and with `refused=` how the binary treats a refused line
//! (`violation`: the reader ends the session `protocol-error`;
//! `invalid`: the command's result is `invalid`). `refused=` is held
//! to the exit the stream's own case expects (the vet suite's
//! `expect.txt`, the drive suite's `mode=session doc=<stem>` rows):
//! `violation` exactly when every such case exits 6. A line is judged
//! after its placeholders are rewritten to representative values, and
//! `{{CLASS}}` under both classes. A stream with no row, or a row with
//! no stream, fails its case.
//!
//! The outbound corpus (`tests/fixtures/session-contract/`) holds
//! `out.ndjson`, lines `#/$defs/out` must accept and which together
//! carry every event type the schema names (and a type it does not
//! name, which a reader skips unvalidated), and `out-refused.ndjson`,
//! lines it must refuse, each for the reason its row of
//! `out-refused.txt` names: `<line> <text>`, where the text must occur
//! in the refusal's instance path and keyword. A line refused for some
//! other reason fails its case, so it cannot hide a regression.
//! What the binary itself writes is judged by the vet suite's session
//! cases (`run.rs`), every line against `#/$defs/out`.
//!
//! `wire/validator/fail-closed` holds the validator to failing closed:
//! a schema with a fault anywhere is refused when it is loaded, before
//! it judges anything (`jsonschema.rs`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::Selection;
use crate::jsonschema::{Fault, Registry};

/// The session wire schema's file name under the contracts directory.
pub(crate) const SCHEMA: &str = "webprobe-session-1.schema.json";

/// The refused corpus file's reasons, beside it.
const REASONS: &str = "out-refused.txt";

/// The expectation list beside each fixture directory's streams.
const EXPECTATIONS: &str = "contract.txt";

/// What each placeholder of a session fixture rewrites to here: a
/// loopback origin as the drive suite serves, its host, and a TLS
/// origin. `{{CLASS}}` is judged under both classes.
const PLACEHOLDERS: [(&str, &str); 3] = [
    ("{{BASE}}", "http://127.0.0.1:41000"),
    ("{{HOST}}", "127.0.0.1"),
    ("{{TLS}}", "https://127.0.0.1:41001"),
];
const CLASSES: [&str; 2] = ["light", "full"];

/// Where the suite's inputs are.
pub(crate) struct Dirs {
    /// The drive suite's session streams.
    pub(crate) session: PathBuf,
    /// The drive suite's expectation list: its `mode=session` rows
    /// name the exit each stream's case takes.
    pub(crate) session_exits: PathBuf,
    /// The vet suite's session category.
    pub(crate) vet_session: PathBuf,
    /// The committed contracts.
    pub(crate) contracts: PathBuf,
    /// The outbound corpus.
    pub(crate) corpus: PathBuf,
}

impl Dirs {
    /// Each fixture directory with the prefix its cases are named
    /// under, and the exits its streams' cases expect.
    fn fixture_sets(&self) -> Result<[(&'static str, &Path, Exits); 2], String> {
        Ok([
            (
                "wire/session",
                &self.session,
                drive_exits(&self.session_exits)?,
            ),
            (
                "wire/vet-session",
                &self.vet_session,
                vet_exits(&self.vet_session.join("expect.txt"))?,
            ),
        ])
    }
}

/// The exits the cases running each stream (by file name) expect.
type Exits = BTreeMap<String, Vec<i64>>;

/// The drive suite's `mode=session doc=<stem> exit=<n>` rows, read as
/// the drive harness reads its manifest: a `#` starts a comment
/// anywhere on a line, and a row is whitespace-separated words, with
/// no quoting.
fn drive_exits(path: &Path) -> Result<Exits, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut out = Exits::new();
    for (index, row) in text.lines().enumerate() {
        let line = index + 1;
        let row = row.split('#').next().unwrap_or("").trim();
        if row.is_empty() {
            continue;
        }
        let fields: Vec<&str> = row.split_whitespace().collect();
        let option = |key: &str| {
            fields
                .iter()
                .skip(1)
                .find_map(|field| field.strip_prefix(key)?.strip_prefix('='))
        };
        if option("mode") != Some("session") {
            continue;
        }
        let (Some(doc), Some(exit)) = (option("doc"), option("exit")) else {
            continue;
        };
        let exit = exit
            .parse()
            .map_err(|_| format!("{}:{line}: exit={exit} is no number", path.display()))?;
        out.entry(format!("{doc}.ndjson")).or_default().push(exit);
    }
    Ok(out)
}

/// The vet suite's `<file> <exit> …` rows.
fn vet_exits(path: &Path) -> Result<Exits, String> {
    let mut out = Exits::new();
    for (line, fields) in crate::manifest::rows(path)? {
        let [file, exit, ..] = fields.as_slice() else {
            continue;
        };
        let exit = exit
            .parse()
            .map_err(|_| format!("{}:{line}: exit {exit} is no number", path.display()))?;
        out.entry(file.clone()).or_default().push(exit);
    }
    Ok(out)
}

/// One case: its name, where it is defined, and what it judges.
struct Case {
    name: String,
    at: PathBuf,
    kind: Kind,
}

enum Kind {
    /// A stream and its row (either may be missing), and the exits
    /// the cases running it expect.
    Fixture {
        stream: Option<PathBuf>,
        row: Option<Row>,
        exits: Vec<i64>,
    },
    /// A corpus file: every line accepted, or every line refused.
    Corpus { path: PathBuf, valid: bool },
    /// The validator fails closed on a broken schema.
    Validator,
}

/// One `contract.txt` row.
#[derive(Clone)]
struct Row {
    /// The 1-based lines `#/$defs/in` must refuse.
    invalid: BTreeSet<usize>,
    refused: Option<String>,
}

/// The suite's outcome.
pub(crate) struct Tally {
    pub(crate) selected: usize,
    pub(crate) passed: usize,
    pub(crate) failures: Vec<String>,
}

/// Every case as `(name, where it is defined)`.
pub(crate) fn names(dirs: &Dirs) -> Result<Vec<(String, PathBuf)>, String> {
    Ok(cases(dirs)?
        .into_iter()
        .map(|case| (case.name, case.at))
        .collect())
}

fn cases(dirs: &Dirs) -> Result<Vec<Case>, String> {
    let mut out = Vec::new();
    for (prefix, dir, exits) in dirs.fixture_sets()? {
        let list = dir.join(EXPECTATIONS);
        let rows = rows(&list)?;
        let mut streams = BTreeMap::new();
        let entries = fs::read_dir(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".ndjson") {
                streams.insert(name, entry.path());
            }
        }
        let files: BTreeSet<&String> = streams.keys().chain(rows.keys()).collect();
        for file in files {
            let stream = streams.get(file).cloned();
            out.push(Case {
                name: format!("{prefix}/{file}"),
                at: stream.clone().unwrap_or_else(|| list.clone()),
                kind: Kind::Fixture {
                    stream,
                    row: rows.get(file).cloned(),
                    exits: exits.get(file).cloned().unwrap_or_default(),
                },
            });
        }
    }
    let corpus = &dirs.corpus;
    for (file, valid) in [("out.ndjson", true), ("out-refused.ndjson", false)] {
        let path = corpus.join(file);
        out.push(Case {
            name: format!("wire/corpus/{file}"),
            at: path.clone(),
            kind: Kind::Corpus { path, valid },
        });
    }
    out.push(Case {
        name: "wire/validator/fail-closed".to_owned(),
        at: dirs.contracts.join(SCHEMA),
        kind: Kind::Validator,
    });
    Ok(out)
}

/// The rows of one `contract.txt`: `file valid|invalid=<n>,… [refused=…]`.
fn rows(path: &Path) -> Result<BTreeMap<String, Row>, String> {
    let mut out = BTreeMap::new();
    for (line, fields) in crate::manifest::rows(path)? {
        let at = format!("{}:{line}", path.display());
        let [file, expect, rest @ ..] = fields.as_slice() else {
            return Err(format!(
                "{at}: expected `file valid|invalid=<lines> [key=value]`"
            ));
        };
        let invalid = match expect.as_str() {
            "valid" => BTreeSet::new(),
            other => {
                let lines = other
                    .strip_prefix("invalid=")
                    .ok_or_else(|| format!("{at}: {other:?} is neither valid nor invalid=…"))?;
                lines
                    .split(',')
                    .map(|n| {
                        n.parse::<usize>()
                            .ok()
                            .filter(|n| *n > 0)
                            .ok_or_else(|| format!("{at}: line {n:?} is no line number"))
                    })
                    .collect::<Result<_, _>>()?
            }
        };
        let mut refused = None;
        for option in rest {
            match option.split_once('=') {
                Some(("refused", how @ ("violation" | "invalid"))) => {
                    refused = Some(how.to_owned());
                }
                _ => {
                    return Err(format!(
                        "{at}: option {option:?} is not refused=violation|invalid"
                    ));
                }
            }
        }
        if invalid.is_empty() != refused.is_none() {
            return Err(format!(
                "{at}: an invalid row says how it is refused (refused=), a valid one does not"
            ));
        }
        if out.insert(file.clone(), Row { invalid, refused }).is_some() {
            return Err(format!("{at}: {file} is listed twice"));
        }
    }
    Ok(out)
}

/// Run the selected cases.
pub(crate) fn suite(dirs: &Dirs, selection: &Selection) -> Result<Tally, String> {
    let all = cases(dirs)?;
    let registry = crate::contracts()?;
    let mut failures = Vec::new();
    let mut passed = 0;
    let selected: Vec<&Case> = all
        .iter()
        .filter(|case| selection.takes(&case.name))
        .collect();
    for case in &selected {
        let outcome = match &case.kind {
            Kind::Fixture { stream, row, exits } => {
                fixture(&registry, stream.as_deref(), row.as_ref(), exits)
            }
            Kind::Corpus { path, valid } => corpus(&registry, path, *valid),
            Kind::Validator => fail_closed(),
        };
        match outcome {
            Ok(note) => {
                passed += 1;
                println!("pass  {}{note}", case.name);
            }
            Err(why) => {
                println!("FAIL  {}  {why}", case.name);
                failures.push(format!("{}: {why}", case.name));
            }
        }
    }
    println!("wire contract: {} cases, {passed} passed", selected.len());
    Ok(Tally {
        selected: selected.len(),
        passed,
        failures,
    })
}

/// One stream against its row.
fn fixture(
    registry: &Registry,
    stream: Option<&Path>,
    row: Option<&Row>,
    exits: &[i64],
) -> Result<String, String> {
    let stream = stream.ok_or("the expectation list names a stream that does not exist")?;
    let row = row.ok_or_else(|| format!("{EXPECTATIONS} records no expectation for it"))?;
    if let Some(how) = row.refused.as_deref() {
        if exits.is_empty() {
            return Err(format!(
                "refused={how}, but no case runs the stream to hold it to an exit"
            ));
        }
        let violation = how == "violation";
        if let Some(exit) = exits.iter().find(|exit| (**exit == 6) != violation) {
            return Err(format!(
                "refused={how}, but a case running the stream expects exit {exit} \
                 (a violation is exactly exit 6)"
            ));
        }
    }
    let text =
        fs::read_to_string(stream).map_err(|error| format!("{}: {error}", stream.display()))?;
    let lines: Vec<&str> = text.lines().collect();
    if let Some(beyond) = row.invalid.iter().find(|n| **n > lines.len()) {
        return Err(format!(
            "the row names line {beyond}, past the stream's {}",
            lines.len()
        ));
    }
    let mut problems = Vec::new();
    let mut refused = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let number = index + 1;
        let wanted_valid = !row.invalid.contains(&number);
        let classed = line.contains("{{CLASS}}");
        for class in CLASSES {
            let under = if classed {
                format!(" ({class})")
            } else {
                String::new()
            };
            let mut line = line.replace("{{CLASS}}", class);
            for (placeholder, value) in PLACEHOLDERS {
                line = line.replace(placeholder, value);
            }
            if let Some(at) = line.find("{{") {
                problems.push(format!(
                    "line {number}: an unknown placeholder at byte {at}"
                ));
                break;
            }
            // `Err(Ok(why))` is a refusal, `Err(Err(why))` a broken
            // schema, which no expectation accepts.
            let verdict = match serde_json::from_str::<Value>(&line) {
                Err(error) => Err(Ok(format!("not JSON: {error}"))),
                Ok(value) => match registry.validate(SCHEMA, "/$defs/in", &value) {
                    Ok(()) => Ok(()),
                    Err(Fault::Refused(why)) => Err(Ok(why.to_string())),
                    Err(fault @ Fault::Broken(_)) => Err(Err(fault.to_string())),
                },
            };
            match (wanted_valid, verdict) {
                (_, Err(Err(fault))) => {
                    problems.push(format!("line {number}{under}: {fault}"));
                }
                (true, Ok(())) => {}
                (true, Err(Ok(why))) => {
                    problems.push(format!(
                        "line {number}{under}: the schema refuses it: {why}"
                    ));
                }
                (false, Err(Ok(why))) => {
                    refused.push(format!("{number}: {why}"));
                }
                (false, Ok(())) => problems.push(format!(
                    "line {number}{under}: the schema accepts a line the session refuses"
                )),
            }
            if !classed {
                break;
            }
        }
    }
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    let mut note = format!("  {} lines", lines.len());
    if let Some(first) = refused.first() {
        let how = row.refused.as_deref().unwrap_or("");
        note.push_str(&format!("; refused ({how}) {first}"));
    }
    Ok(note)
}

/// One corpus file: every line accepted (and together every event type
/// the schema names), or every line refused for the reason its row
/// names.
fn corpus(registry: &Registry, path: &Path, valid: bool) -> Result<String, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let reasons = if valid {
        BTreeMap::new()
    } else {
        reasons(&path.with_file_name(REASONS))?
    };
    let known = known_types(registry)?;
    let mut problems = Vec::new();
    let mut types = BTreeSet::new();
    let mut count = 0;
    let mut skipped = 0;
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        count += 1;
        let value: Value = serde_json::from_str(line)
            .map_err(|error| format!("line {number}: not JSON: {error}"))?;
        let kind = value.get("type").and_then(Value::as_str);
        if let Some(kind) = kind {
            types.insert(kind.to_owned());
        }
        // A type the schema does not name is a later build's event,
        // which a reader skips: never validated, and so never refused.
        if kind.is_some_and(|kind| !known.iter().any(|known| known == kind)) {
            if !valid {
                problems.push(format!(
                    "line {number}: its type is none the schema names, so a reader skips it and it cannot be refused"
                ));
            }
            skipped += 1;
            continue;
        }
        match (valid, registry.validate(SCHEMA, "/$defs/out", &value)) {
            (_, Err(fault @ Fault::Broken(_))) => {
                problems.push(format!("line {number}: {fault}"));
            }
            (true, Err(why)) => problems.push(format!("line {number}: {why}")),
            (false, Ok(())) => problems.push(format!(
                "line {number}: the schema accepts a line it must refuse"
            )),
            (false, Err(Fault::Refused(why))) => match reasons.get(&number) {
                Some(wanted) if why.brief().contains(wanted.as_str()) => {}
                Some(wanted) => problems.push(format!(
                    "line {number}: refused at {}, not for {wanted:?}",
                    why.brief()
                )),
                None => problems.push(format!(
                    "line {number}: {REASONS} names no reason for it (refused at {})",
                    why.brief()
                )),
            },
            (true, Ok(())) => {}
        }
    }
    if let Some(beyond) = reasons.keys().find(|line| **line > count) {
        problems.push(format!(
            "{REASONS} names line {beyond}, past the file's {count}"
        ));
    }
    if count == 0 {
        problems.push("the corpus file holds no line".to_owned());
    }
    if valid {
        if skipped == 0 {
            problems.push(
                "no line carries a type the schema does not name, which a reader skips".to_owned(),
            );
        }
        for kind in known {
            if !types.contains(&kind) {
                problems.push(format!("no line carries the event type {kind}"));
            }
        }
    }
    if problems.is_empty() {
        Ok(format!(
            "  {count} lines, {skipped} of a type the schema does not name"
        ))
    } else {
        Err(problems.join("; "))
    }
}

/// The rows of `out-refused.txt`: `<line> <text>`.
fn reasons(path: &Path) -> Result<BTreeMap<usize, String>, String> {
    let mut out = BTreeMap::new();
    for (line, fields) in crate::manifest::rows(path)? {
        let at = format!("{}:{line}", path.display());
        let [number, text] = fields.as_slice() else {
            return Err(format!("{at}: expected `<line> <text>`"));
        };
        let number = number
            .parse::<usize>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| format!("{at}: {number:?} is no line number"))?;
        if out.insert(number, text.clone()).is_some() {
            return Err(format!("{at}: line {number} is named twice"));
        }
    }
    Ok(out)
}

/// The outbound event types the schema names: the `type` constants of
/// `#/$defs/out`'s branches.
pub(crate) fn known_types(registry: &Registry) -> Result<Vec<String>, String> {
    registry.pinned_types(SCHEMA, "/$defs/out")
}

/// The binary's `hello` against the schema: `protocol` is the schema's
/// title and `capabilities` its published list, entry for entry. The
/// first problem, or none.
pub(crate) fn hello_contract(registry: &Registry, hello: &Value) -> Option<String> {
    let schema = match registry.schema(SCHEMA) {
        Ok(schema) => schema,
        Err(why) => return Some(why),
    };
    let title = schema.get("title");
    if hello.get("protocol") != title {
        return Some(format!(
            "hello.protocol {} is not the schema's title {}",
            shown(hello.get("protocol")),
            shown(title)
        ));
    }
    let known = schema.pointer("/$defs/capability_known/enum");
    if hello.get("capabilities") != known {
        return Some(format!(
            "hello.capabilities {} are not the schema's capability_known {}",
            shown(hello.get("capabilities")),
            shown(known)
        ));
    }
    None
}

/// A value as its JSON, or `absent`.
fn shown(value: Option<&Value>) -> String {
    value.map_or_else(|| "absent".to_owned(), Value::to_string)
}

/// Schemas each broken in one way, at places a judge that stops at the
/// first refusal or the first match would never reach: after a refusal
/// in the same subschema, in an `anyOf` branch after the one that
/// matches, in a `then` no value takes, in a `then` with no `if`, in a
/// definition nothing refers to, and in a keyword's value.
const BROKEN: [(&str, &str); 12] = [
    (
        "unknown keyword after a refusal under not",
        r#"{ "not": { "type": "number", "frobnicate": 1 } }"#,
    ),
    (
        "unknown keyword after a refusal under if",
        r#"{ "if": { "type": "number", "frobnicate": 1 }, "then": true }"#,
    ),
    (
        "unresolved ref after a match in anyOf",
        r##"{ "anyOf": [{ "type": "string" }, { "$ref": "#/nowhere" }] }"##,
    ),
    (
        "unknown type after a match in oneOf",
        r#"{ "oneOf": [{ "type": "string" }, { "type": "strnig" }] }"#,
    ),
    (
        "bad pattern in a then no value takes",
        r#"{ "if": false, "then": { "pattern": "(" } }"#,
    ),
    ("then without if", r#"{ "then": { "type": "string" } }"#),
    (
        "unknown keyword in an unreferenced definition",
        r#"{ "$defs": { "spare": { "frobnicate": 1 } } }"#,
    ),
    (
        "required that is no list of names",
        r#"{ "required": "name" }"#,
    ),
    (
        "properties that is no object",
        r#"{ "properties": ["name"] }"#,
    ),
    (
        "minLength that is no whole number",
        r#"{ "minLength": -1 }"#,
    ),
    ("maximum that is no number", r#"{ "maximum": "9" }"#),
    ("empty anyOf", r#"{ "anyOf": [] }"#),
];

/// The validator fails closed: a schema broken anywhere is refused
/// when it is loaded, and the same schema without the fault loads and
/// judges.
fn fail_closed() -> Result<String, String> {
    let doc = |body: &str| -> Result<Value, String> {
        let mut value: Value = serde_json::from_str(body).map_err(|error| error.to_string())?;
        value["$id"] = Value::from("https://webprobe.invalid/fail-closed.schema.json");
        Ok(value)
    };
    let mut problems = Vec::new();
    for (name, body) in BROKEN {
        if Registry::of(vec![doc(body)?]).is_ok() {
            problems.push(format!("{name}: the schema loads"));
        }
    }
    let sound = Registry::of(vec![doc(
        r#"{ "not": { "type": "number" }, "if": { "type": "string" }, "then": { "minLength": 2 } }"#,
    )?])?;
    let file = "fail-closed.schema.json";
    match (
        sound.validate(file, "", &Value::from("text")),
        sound.validate(file, "", &Value::from(1)),
        sound.validate(file, "", &Value::from("t")),
    ) {
        (Ok(()), Err(Fault::Refused(_)), Err(Fault::Refused(_))) => {}
        other => problems.push(format!("the sound schema judged {other:?}")),
    }
    if problems.is_empty() {
        Ok(format!("  {} broken schemas refused at load", BROKEN.len()))
    } else {
        Err(problems.join("; "))
    }
}
