//! The schema-version promise, checked against a committed lock.
//!
//! `schema-compat/compat.lock.json` records what the current major of
//! the document schema promises: its version, the sha256 of every file
//! of the compatibility corpus, the rows of the corpus manifest, the
//! refusal and exit code lists, and a baseline copy of every JSON
//! contract under `contracts/`. The check compares the tree with it:
//!
//! - Within the lock's major, a locked corpus file stays present and
//!   byte-identical, and a locked manifest row stays present. A corpus
//!   file or row the lock does not list fails until `--update` records
//!   it, and a row must name a corpus file. A code list may only grow
//!   at its end.
//! - Editing or removing what is locked is allowed only when every
//!   schema document's `version="N"` is one above the lock's and
//!   `schema-compat/notes/N.md` records the break. The check then asks
//!   for `--update`, which opens the lock for N, in the same change.
//! - Every major from 2 up has its note.
//! - A schema note from version 4 on has a `Users tried` section that
//!   names each known user of the schema and the binary, with the commit
//!   tried against the new one and the result.
//! - A contract `contracts/X-K.schema.json` is compared structurally
//!   with its baseline, whatever the schema's version: additions a
//!   reader ignores pass, anything else is breaking and goes to a new
//!   file `X-(K+1)` with a note `schema-compat/notes/X-(K+1).md`. A
//!   contract the lock does not list fails until `--update` records it,
//!   and nothing else may sit under `contracts/`.
//! - The lock is in its canonical form, and, where git can show the
//!   lock at the merge-base with `origin/main` and it is of the same
//!   major, it holds everything that lock held (`git.rs`).
//!
//! `--update` rewrites the lock from the tree, and refuses while the
//! check finds anything but unrecorded additions: it never records a
//! breaking change. `--init` writes the first lock, and refuses when
//! one exists. The rules are stated for maintainers in
//! `schema-compat/README.md`.

mod cases;
mod git;
mod lock;
mod tree;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::jsonschema;

pub(crate) use cases::cases;

/// The lock, relative to the root.
const LOCK: &str = "schema-compat/compat.lock.json";
/// The lock's file name in the corpus.
const LOCK_NAME: &str = "compat.lock.json";
/// The lock's own format spelling.
const FORMAT: &str = "webprobe-schema-compat-lock/1";
/// The compatibility corpus.
const CORPUS: &str = "schema-compat";
/// The corpus manifest, whose rows are locked one by one.
const MANIFEST: &str = "expect.txt";
/// The compatibility notes, one per major after 1 and one per contract
/// major after 1.
const NOTES: &str = "schema-compat/notes";
/// The schema documents, each declaring `version="N"`.
const SCHEMA: &str = "schema";
/// The published JSON contracts.
const CONTRACTS: &str = "contracts";
/// The command that rewrites the lock, as a remedy spells it.
const UPDATE: &str = "`cargo run -p xtask -- compat --update`";
/// The command that writes the first lock.
const INIT: &str = "`cargo run -p xtask -- compat --init`";
/// The first schema major whose note records what was tried with its users.
const USERS_FROM: u64 = 4;
/// The users whose try a schema note records.
const USERS: [&str; 3] = ["takt", "Pages", "loam"];
/// The heading of that record in a schema note.
const USERS_HEADING: &str = "Users tried";
/// The committed code lists the fixtures compare with the build.
const CODE_LISTS: [(&str, &str); 3] = [
    ("plan-codes", "tests/fixtures/vet/contract/plan-codes.txt"),
    (
        "report-codes",
        "tests/fixtures/vet/contract/report-codes.txt",
    ),
    ("exit-codes", "tests/fixtures/vet/contract/exit-codes.txt"),
];

/// What the lock records, and what the tree holds now.
#[derive(Debug)]
struct Snapshot {
    version: u64,
    /// Corpus file, relative to the corpus, to `sha256:<hex>`.
    corpus: BTreeMap<String, String>,
    /// The manifest's rows, fields joined by one space.
    rows: Vec<String>,
    /// Code list name to its entries.
    codes: BTreeMap<String, Vec<String>>,
    /// Contract file name to its schema.
    contracts: BTreeMap<String, Value>,
}

impl Snapshot {
    fn empty(version: u64) -> Self {
        Self {
            version,
            corpus: BTreeMap::new(),
            rows: Vec::new(),
            codes: BTreeMap::new(),
            contracts: BTreeMap::new(),
        }
    }
}

/// What the check found, by kind.
#[derive(Debug, Default)]
struct Verdict {
    /// A change the lock does not allow: a break without a bump, a
    /// missing note, a broken contract, a stray file.
    breaking: Vec<String>,
    /// What the lock does not record yet: an addition, a bump, a lock
    /// out of its canonical form.
    unrecorded: Vec<String>,
}

/// What to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Check the tree against the lock; write nothing.
    Check,
    /// Rewrite the lock from the tree, unless the check finds a break.
    Update,
    /// Write the first lock; refused when one exists.
    Init,
}

/// The outcome of one run: the findings (none is a pass), the notes,
/// and what was written.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    pub(crate) findings: Vec<String>,
    pub(crate) notes: Vec<String>,
    pub(crate) wrote: Option<String>,
}

/// Run `mode` over the tree under `root`, printing notes and what was
/// written on stdout.
pub(crate) fn run(root: &Path, mode: Mode) -> Result<(), Vec<String>> {
    let outcome = evaluate(root, mode);
    // On stderr, where the map parses them as warnings: a run without
    // the growth guard says so in relmap's own output.
    for note in &outcome.notes {
        eprintln!("xtask: compat: warning: {note}");
    }
    if let Some(wrote) = &outcome.wrote {
        println!("{wrote}");
    }
    if outcome.findings.is_empty() {
        Ok(())
    } else {
        Err(outcome.findings)
    }
}

/// Run `mode` over the tree under `root`.
pub(crate) fn evaluate(root: &Path, mode: Mode) -> Outcome {
    let mut outcome = Outcome::default();
    let fail = |found: Vec<String>, notes: Vec<String>| Outcome {
        findings: found
            .into_iter()
            .map(|finding| format!("compat: {finding}"))
            .collect(),
        notes,
        wrote: None,
    };
    let (now, strays) = match tree::snapshot(root) {
        Ok(read) => read,
        Err(found) => return fail(found, Vec::new()),
    };
    let text = fs::read_to_string(root.join(LOCK)).ok();
    let mut verdict;
    match (mode, &text) {
        (Mode::Init, Some(_)) => {
            return fail(
                vec![format!(
                    "{LOCK} exists: --init writes only the first lock; {UPDATE} rewrites one"
                )],
                Vec::new(),
            );
        }
        (Mode::Init, None) => {
            // A lock the base branch holds is restored, not written anew.
            if let git::Base::Lock { at, .. } = git::base(root) {
                return fail(
                    vec![format!(
                        "{LOCK} is missing here and {at} holds one: restore it with `git checkout` rather than writing a new one"
                    )],
                    Vec::new(),
                );
            }
            verdict = judge(root, &Snapshot::empty(now.version), &now);
        }
        (_, None) => {
            return fail(
                vec![format!(
                    "{LOCK} is missing: the first lock is written by {INIT}, never by a deletion and --update"
                )],
                Vec::new(),
            );
        }
        (_, Some(text)) => {
            let lock = match lock::parse(text) {
                Ok(lock) => lock,
                Err(problem) => return fail(vec![format!("{LOCK} {problem}")], Vec::new()),
            };
            verdict = judge(root, &lock, &now);
            if *text != lock::render(&lock) {
                verdict.unrecorded.push(format!(
                    "{LOCK} is not in its canonical form (sorted keys, two-space indent): run {UPDATE} to rewrite it"
                ));
            }
            match git::base(root) {
                git::Base::Skipped(why) => outcome
                    .notes
                    .push(format!("the lock's growth guard is skipped: {why}")),
                git::Base::Absent(at) => outcome.notes.push(format!(
                    "the lock's growth guard has nothing to compare: the merge-base {at} with origin/main holds no lock"
                )),
                git::Base::Unreadable(why) => verdict
                    .breaking
                    .push(format!("the lock's growth guard cannot read its base: {why}")),
                git::Base::Lock { at, text } => match lock::parse(&text) {
                    Err(problem) => verdict
                        .breaking
                        .push(format!("{LOCK} at {at} {problem}")),
                    Ok(base) if base.version > lock.version => verdict.breaking.push(format!(
                        "{LOCK} records version {}, below the version {} the lock at {at} records",
                        lock.version, base.version
                    )),
                    Ok(base) if base.version == lock.version => {
                        verdict.breaking.extend(lock::shrinks(&base, &lock, &at));
                    }
                    Ok(base) => {
                        // A bump: the corpus and the codes reopen, the
                        // contracts do not.
                        if lock.version != base.version + 1 {
                            verdict.breaking.push(format!(
                                "{LOCK} records version {}, more than one above the version {} the lock at {at} records: a bump goes one major at a time",
                                lock.version, base.version
                            ));
                        }
                        verdict
                            .breaking
                            .extend(lock::contracts_shrink(&base, &lock, &at));
                    }
                },
            }
        }
    }
    verdict.breaking.extend(strays);
    let found: Vec<String> = match mode {
        Mode::Check => verdict
            .breaking
            .into_iter()
            .chain(verdict.unrecorded)
            .collect(),
        Mode::Update | Mode::Init if !verdict.breaking.is_empty() => {
            let mut found = verdict.breaking;
            found.push(format!(
                "{LOCK} is left as it is: --update and --init record additions and a bump, never a break"
            ));
            found
        }
        Mode::Update | Mode::Init => match fs::write(root.join(LOCK), lock::render(&now)) {
            Ok(()) => {
                outcome.wrote = Some(format!(
                    "wrote {LOCK}: version {}, {} corpus files, {} rows, {} code lists, {} contracts",
                    now.version,
                    now.corpus.len(),
                    now.rows.len(),
                    now.codes.len(),
                    now.contracts.len()
                ));
                Vec::new()
            }
            Err(error) => vec![format!("cannot write {LOCK}: {error}")],
        },
    };
    Outcome {
        findings: found
            .into_iter()
            .map(|finding| format!("compat: {finding}"))
            .collect(),
        ..outcome
    }
}

/// Compare the tree with the lock.
fn judge(root: &Path, lock: &Snapshot, now: &Snapshot) -> Verdict {
    let mut verdict = Verdict::default();
    let remedy = |what: &str| {
        format!(
            "{what} is a breaking schema change: undo it, or bump `version=` in every document under {SCHEMA}/ to {} and record what broke and how a consumer migrates in {NOTES}/{}.md",
            lock.version + 1,
            lock.version + 1
        )
    };
    if now.version < lock.version {
        verdict.breaking.push(format!(
            "{SCHEMA}/ declares version=\"{}\", below the lock's {}",
            now.version, lock.version
        ));
    } else if now.version > lock.version + 1 {
        verdict.breaking.push(format!(
            "{SCHEMA}/ declares version=\"{}\", more than one above the lock's {}: a bump goes one major at a time",
            now.version, lock.version
        ));
    } else if now.version == lock.version + 1 {
        // A bump licenses the break; the lock follows it in the same
        // change, so the new major is protected from its first commit.
        verdict.unrecorded.push(format!(
            "{SCHEMA}/ declares version=\"{}\" and the lock still holds {}: run {UPDATE} to open the lock for {}",
            now.version, lock.version, now.version
        ));
    }
    for major in 2..=now.version {
        if let Some(problem) = note(root, &major.to_string(), &format!("version {major}")) {
            verdict.breaking.push(problem);
        }
        if major >= USERS_FROM {
            verdict.breaking.extend(users(root, major));
        }
    }
    // A row names its document first; a row whose document is not a
    // hashed corpus file would be accepted unlocked.
    for row in &now.rows {
        let first = tree::fields(row)
            .ok()
            .and_then(|fields| fields.into_iter().next())
            .unwrap_or_default();
        let file = first.trim_matches('"');
        if !now.corpus.contains_key(file) {
            verdict.breaking.push(format!(
                "{CORPUS}/{MANIFEST} row `{row}` names {file}, which is not a corpus file the lock hashes: a document lives in {CORPUS}/, outside notes/*.md and the top-level README.md, {MANIFEST} and the lock"
            ));
        }
    }

    if now.version == lock.version {
        for (file, digest) in &lock.corpus {
            match now.corpus.get(file) {
                None => verdict.breaking.push(format!(
                    "{CORPUS}/{file} is locked under version {} and was removed: {}",
                    lock.version,
                    remedy("removing a compat document")
                )),
                Some(current) if current != digest => verdict.breaking.push(format!(
                    "{CORPUS}/{file} is locked under version {} and was edited: {}",
                    lock.version,
                    remedy("editing a compat document")
                )),
                Some(_) => {}
            }
        }
        for file in now.corpus.keys() {
            if !lock.corpus.contains_key(file) {
                verdict.unrecorded.push(format!(
                    "{CORPUS}/{file} is not in {LOCK}: run {UPDATE} to lock it"
                ));
            }
        }
        for row in &lock.rows {
            if !now.rows.contains(row) {
                verdict.breaking.push(format!(
                    "{CORPUS}/{MANIFEST} no longer holds the locked row `{row}`: {}",
                    remedy("changing a compat expectation")
                ));
            }
        }
        for row in &now.rows {
            if !lock.rows.contains(row) {
                verdict.unrecorded.push(format!(
                    "{CORPUS}/{MANIFEST} row `{row}` is not in {LOCK}: run {UPDATE} to lock it"
                ));
            }
        }
        for (name, locked) in &lock.codes {
            let path = code_list_path(name);
            let Some(current) = now.codes.get(name) else {
                verdict.breaking.push(format!(
                    "{path} is locked and was removed: {}",
                    remedy("removing a code list")
                ));
                continue;
            };
            if let Some(change) = changed_prefix(locked, current) {
                verdict.breaking.push(format!(
                    "{path}: {change}; a code may only be added at the end: {}",
                    remedy("renaming, removing or moving a code")
                ));
            }
        }
        for name in now.codes.keys() {
            if !lock.codes.contains_key(name) {
                verdict.unrecorded.push(format!(
                    "{} is not in {LOCK}: run {UPDATE} to lock it",
                    code_list_path(name)
                ));
            }
        }
    }

    for (file, baseline) in &lock.contracts {
        let Some((base, major)) = contract_name(file) else {
            verdict.breaking.push(format!(
                "{LOCK} locks `{file}`, which names no contract major"
            ));
            continue;
        };
        let next = format!("{base}-{}", major + 1);
        let Some(current) = now.contracts.get(file) else {
            verdict.breaking.push(format!(
                "{CONTRACTS}/{file} is locked and was removed: a published contract stays; a breaking change goes to {CONTRACTS}/{next}.schema.json"
            ));
            continue;
        };
        for change in jsonschema::breaking(baseline, current) {
            verdict.breaking.push(format!(
                "{CONTRACTS}/{file} {change}: a breaking contract change; restore it, and publish the change as {CONTRACTS}/{next}.schema.json with a note at {NOTES}/{next}.md"
            ));
        }
    }
    for file in now.contracts.keys() {
        let Some((base, major)) = contract_name(file) else {
            continue;
        };
        if major >= 2 {
            let stem = format!("{base}-{major}");
            if let Some(problem) = note(root, &stem, &format!("{base}/{major}")) {
                verdict.breaking.push(problem);
            }
        }
        if !lock.contracts.contains_key(file) {
            verdict.unrecorded.push(format!(
                "{CONTRACTS}/{file} is not in {LOCK}: run {UPDATE} to record its baseline"
            ));
        }
    }
    verdict
}

/// The note `NOTES/<name>.md`: present, a heading line naming `names`,
/// and a body under it. `None` when it is in order.
fn note(root: &Path, name: &str, names: &str) -> Option<String> {
    let path = format!("{NOTES}/{name}.md");
    let Ok(text) = fs::read_to_string(root.join(&path)) else {
        return Some(format!(
            "{path} is missing: {names} is a breaking change and needs a compatibility note naming it, what broke and how a consumer migrates"
        ));
    };
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    let heading = lines.next().unwrap_or_default();
    if !heading.starts_with('#') || !names_word(&heading.to_lowercase(), &names.to_lowercase()) {
        return Some(format!("{path} must open with a heading naming `{names}`"));
    }
    if lines.next().is_none() {
        return Some(format!(
            "{path} has no body: say what broke under {names} and how a consumer migrates"
        ));
    }
    None
}

/// What the note of schema version `major` lacks in its `Users tried`
/// section: one line `- USER COMMIT: RESULT` for each known user. A
/// missing note is `note`'s finding.
fn users(root: &Path, major: u64) -> Vec<String> {
    let path = format!("{NOTES}/{major}.md");
    let Ok(text) = fs::read_to_string(root.join(&path)) else {
        return Vec::new();
    };
    let Some(entries) = user_entries(&text) else {
        return vec![format!(
            "{path} has no `## {USERS_HEADING}` section: run each of {} against version {major} and record `- USER COMMIT: RESULT` for each",
            USERS.join(", ")
        )];
    };
    USERS
        .iter()
        .filter(|user| !entries.iter().any(|entry| tried(entry, user)))
        .map(|user| {
            format!(
                "{path}: `{USERS_HEADING}` has no line `- {user} COMMIT: RESULT`, with a commit of 7 to 40 hex digits and what came of it"
            )
        })
        .collect()
}

/// The list entries of a note's `## Users tried` section, each with its
/// indented continuation lines; `None` without the section. Fenced
/// blocks and HTML comments are not read, and only a heading of level 1
/// or 2 ends the section.
fn user_entries(text: &str) -> Option<Vec<String>> {
    let mut found = false;
    let mut inside = false;
    let mut fenced = false;
    let mut commented = false;
    let mut entries: Vec<String> = Vec::new();
    for line in text.lines() {
        if commented {
            commented = !line.contains("-->");
            continue;
        }
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        if line.trim_start().starts_with("<!--") {
            commented = !line.contains("-->");
            continue;
        }
        if line.starts_with("# ") || line.starts_with("## ") {
            inside = line.strip_prefix("## ").map(str::trim) == Some(USERS_HEADING);
            found |= inside;
        } else if inside && line.starts_with("- ") {
            entries.push(line.to_owned());
        } else if inside
            && line.starts_with(' ')
            && let Some(entry) = entries.last_mut()
        {
            entry.push(' ');
            entry.push_str(line.trim());
        }
    }
    found.then_some(entries)
}

/// Whether `entry` records a try of `user`: its commit and a result.
fn tried(entry: &str, user: &str) -> bool {
    let Some((commit, result)) = entry
        .strip_prefix("- ")
        .and_then(|rest| rest.strip_prefix(user))
        .and_then(|rest| rest.strip_prefix(' '))
        .and_then(|rest| rest.split_once(':'))
    else {
        return false;
    };
    let commit = commit.trim_matches('`');
    (7..=40).contains(&commit.len())
        && commit.bytes().all(|byte| byte.is_ascii_hexdigit())
        && !result.trim().is_empty()
}

/// Whether `text` holds `word` not run on into a further letter or
/// digit: `version 2` is not named by `version 21`.
fn names_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(at, _)| {
        !text[at + word.len()..]
            .chars()
            .next()
            .is_some_and(char::is_alphanumeric)
    })
}

/// The first difference that makes `locked` no longer a prefix of
/// `current`.
fn changed_prefix(locked: &[String], current: &[String]) -> Option<String> {
    for (at, want) in locked.iter().enumerate() {
        match current.get(at) {
            Some(have) if have == want => {}
            Some(have) => {
                return Some(format!(
                    "entry {} is `{have}` where the lock holds `{want}`",
                    at + 1
                ));
            }
            None => {
                return Some(format!(
                    "the list ends at {} entries, the lock holds {} from `{want}`",
                    current.len(),
                    locked.len()
                ));
            }
        }
    }
    None
}

/// `X-K.schema.json` to `(X, K)`.
fn contract_name(file: &str) -> Option<(&str, u64)> {
    let stem = file.strip_suffix(".schema.json")?;
    let (base, major) = stem.rsplit_once('-')?;
    let major = major.parse().ok().filter(|major| *major >= 1)?;
    (!base.is_empty()).then_some((base, major))
}

fn code_list_path(name: &str) -> String {
    CODE_LISTS
        .iter()
        .find(|(list, _)| *list == name)
        .map_or_else(
            || format!("code list {name}"),
            |(_, path)| (*path).to_owned(),
        )
}
