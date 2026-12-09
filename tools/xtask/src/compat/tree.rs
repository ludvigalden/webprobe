//! What the tree holds now: the schema's major, the corpus files and
//! their digests, the manifest rows, the code lists and the contracts.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use kdlith_parse::{Event, Parser, Value as Kdl};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{CODE_LISTS, CONTRACTS, CORPUS, LOCK_NAME, MANIFEST, SCHEMA, Snapshot};

/// Read the tree under `root`. A problem that leaves nothing to compare
/// is an error; a stray file is a finding the snapshot carries.
pub(super) fn snapshot(root: &Path) -> Result<(Snapshot, Vec<String>), Vec<String>> {
    let mut errors = Vec::new();
    let mut strays = Vec::new();
    let version = schema_version(root).unwrap_or_else(|problem| {
        errors.push(problem);
        0
    });
    let mut corpus = BTreeMap::new();
    if let Err(problem) = walk(&root.join(CORPUS), "", &mut corpus) {
        errors.push(problem);
    }
    let rows = match fs::read_to_string(root.join(CORPUS).join(MANIFEST)) {
        Ok(text) => rows(&text).unwrap_or_else(|problem| {
            errors.push(format!("{CORPUS}/{MANIFEST}: {problem}"));
            Vec::new()
        }),
        Err(error) => {
            errors.push(format!("cannot read {CORPUS}/{MANIFEST}: {error}"));
            Vec::new()
        }
    };
    let mut codes = BTreeMap::new();
    for (name, path) in CODE_LISTS {
        if let Ok(text) = fs::read_to_string(root.join(path)) {
            let entries = text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(str::to_owned)
                .collect();
            codes.insert(name.to_owned(), entries);
        }
    }
    let contracts = contracts(root, &mut errors, &mut strays);
    if errors.is_empty() {
        Ok((
            Snapshot {
                version,
                corpus,
                rows,
                codes,
                contracts,
            },
            strays,
        ))
    } else {
        Err(errors)
    }
}

/// Every top-level `X-K.schema.json` under `contracts/`; anything else
/// there is a stray.
fn contracts(
    root: &Path,
    errors: &mut Vec<String>,
    strays: &mut Vec<String>,
) -> BTreeMap<String, Value> {
    let mut contracts = BTreeMap::new();
    let entries = match fs::read_dir(root.join(CONTRACTS)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return contracts,
        Err(error) => {
            errors.push(format!("cannot read {CONTRACTS}/: {error}"));
            return contracts;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_file = entry.file_type().is_ok_and(|kind| kind.is_file());
        if !is_file || super::contract_name(&name).is_none() {
            let shown = if is_file { name } else { format!("{name}/") };
            strays.push(format!(
                "{CONTRACTS}/{shown} is not a contract: {CONTRACTS}/ holds only top-level X-K.schema.json files"
            ));
            continue;
        }
        let parsed = fs::read_to_string(entry.path())
            .map_err(|error| error.to_string())
            .and_then(|text| {
                serde_json::from_str::<Value>(&text).map_err(|error| error.to_string())
            });
        match parsed {
            Ok(value) => {
                contracts.insert(name, value);
            }
            Err(error) => errors.push(format!("cannot read {CONTRACTS}/{name}: {error}")),
        }
    }
    contracts
}

/// The `N` every schema document declares as `schema webprobe …
/// version="N"`, read with the KDL parser, so a comment or a
/// slashdashed node is never taken for it. Every document must declare
/// one, and all the same.
fn schema_version(root: &Path) -> Result<u64, String> {
    let dir = root.join(SCHEMA);
    let mut names = Vec::new();
    for entry in fs::read_dir(&dir)
        .map_err(|error| format!("cannot read {SCHEMA}/: {error}"))?
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        // The tree is flat: a document in a subdirectory would escape
        // the version read, so none may be there.
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            return Err(format!(
                "{SCHEMA}/{name}/ is a directory: the schema's documents sit directly under {SCHEMA}/"
            ));
        }
        if name.ends_with(".kdl") {
            names.push(name);
        }
    }
    names.sort();
    if names.is_empty() {
        return Err(format!("{SCHEMA}/ holds no .kdl document"));
    }
    let mut seen: Vec<(String, u64)> = Vec::new();
    for name in names {
        let path = format!("{SCHEMA}/{name}");
        let text = fs::read_to_string(dir.join(&name))
            .map_err(|error| format!("cannot read {path}: {error}"))?;
        seen.push((path.clone(), declared(&path, &text)?));
    }
    let (first, version) = seen[0].clone();
    if let Some((other, differs)) = seen.iter().find(|(_, number)| *number != version) {
        return Err(format!(
            "{first} declares version=\"{version}\" and {other} version=\"{differs}\": every schema document declares the same major"
        ));
    }
    Ok(version)
}

/// The version of the one top-level `schema webprobe` node of a document.
fn declared(path: &str, text: &str) -> Result<u64, String> {
    let mut parser = Parser::new(text);
    let mut depth = 0usize;
    // The top-level node being read: whether it is `schema`, whether its
    // first argument was `webprobe`, its version, and its argument count.
    let mut current: Option<(bool, bool, Option<String>, usize)> = None;
    let mut found: Vec<Option<String>> = Vec::new();
    loop {
        let event = parser
            .next_event()
            .map_err(|error| format!("{path} does not parse: {error:?}"))?;
        let Some(event) = event else { break };
        match event.item {
            Event::Node { name, .. } => {
                if depth == 0 {
                    current = Some((name == "schema", false, None, 0));
                }
                depth += 1;
            }
            Event::Entry(entry) if depth == 1 => {
                if let Some((true, webprobe, version, args)) = current.as_mut() {
                    match (entry.name.as_deref(), entry.value) {
                        (None, value) => {
                            if *args == 0 {
                                *webprobe = matches!(value, Kdl::String(ref s) if s == "webprobe");
                            }
                            *args += 1;
                        }
                        (Some("version"), Kdl::String(number)) => {
                            *version = Some(number.into_owned());
                        }
                        _ => {}
                    }
                }
            }
            Event::End => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if let Some((true, true, version, _)) = current.take() {
                        found.push(version);
                    }
                }
            }
            _ => {}
        }
    }
    match found.as_slice() {
        [Some(number)] => number
            .parse()
            .map_err(|_| format!("{path}: version=\"{number}\" is not a whole number")),
        [None] => Err(format!(
            "{path}: `schema webprobe` has no version=\"N\" property"
        )),
        [] => Err(format!(
            "{path} has no top-level `schema webprobe version=\"N\"` node"
        )),
        _ => Err(format!(
            "{path} has more than one top-level `schema webprobe` node"
        )),
    }
}

/// The manifest's rows: each row's fields as the fixtures harness
/// splits them (a `"…"` span keeps its spaces), joined by one space.
/// The quotes are kept, so the row reads as written.
pub(super) fn rows(text: &str) -> Result<Vec<String>, String> {
    let mut rows = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields = fields(line).map_err(|why| format!("line {}: {why}", index + 1))?;
        rows.push(fields.join(" "));
    }
    Ok(rows)
}

/// The fields of one row, quotes kept.
pub(super) fn fields(line: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    for ch in line.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                field.push(ch);
            }
            c if c.is_whitespace() && !quoted => {
                if !field.is_empty() {
                    fields.push(std::mem::take(&mut field));
                }
            }
            c => field.push(c),
        }
    }
    if quoted {
        return Err("a quote is not closed".to_owned());
    }
    if !field.is_empty() {
        fields.push(field);
    }
    Ok(fields)
}

/// Every corpus file under `dir` with its digest. Not hashed, and so not
/// corpus files: the top-level README.md, expect.txt and the lock, and
/// the notes, `notes/*.md`. Everything else is, dotfiles included.
fn walk(dir: &Path, relative: &str, into: &mut BTreeMap<String, String>) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|error| format!("cannot read {}: {error}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read {}: {error}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = if relative.is_empty() {
            name.clone()
        } else {
            format!("{relative}/{name}")
        };
        let kind = entry
            .file_type()
            .map_err(|error| format!("cannot read {CORPUS}/{path}: {error}"))?;
        if kind.is_dir() {
            walk(&entry.path(), &path, into)?;
        } else if !excluded(&path) {
            let bytes = fs::read(entry.path())
                .map_err(|error| format!("cannot read {CORPUS}/{path}: {error}"))?;
            into.insert(path, sha256(&bytes));
        }
    }
    Ok(())
}

/// Whether a path under the corpus is one of the files that are not
/// corpus files.
pub(super) fn excluded(path: &str) -> bool {
    [MANIFEST, LOCK_NAME, "README.md"].contains(&path)
        || path
            .strip_prefix("notes/")
            .is_some_and(|note| !note.contains('/') && note.ends_with(".md"))
}

fn sha256(bytes: &[u8]) -> String {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}
