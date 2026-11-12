//! Regeneration of the document reader crate from the schema, through
//! the pinned kdlith generator. The packaging normalization and why it
//! exists are described in this crate's README.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use kdlith_codegen::{GeneratedTree, Packaging};
use kdlith_engine::{Extensions, LAYERED, ReadOptions};

const CRATE_NAME: &str = "webprobe-kdl";
const CRATE_DIR: &str = "pkg/rs/webprobe-kdl";
const SCHEMA_ENTRY: &str = "schema/webprobe.kdl";
const MANIFEST: &str = "Cargo.toml";
const OUTPUT_MANIFEST: &str = "kdlith-manifest";
const GENERATOR_LINE: &str = "#@ generator kdlith version=";
const SIBLING_LINTS: &str = "[lints.clippy]\nall = { level = \"warn\", priority = -1 }\n";
const WORKSPACE_LINTS: &str = "[lints]\nworkspace = true\n";

/// Regenerate the reader crate, or with `check` compare it.
pub(crate) fn run(root: &Path, check: bool) -> Result<(), Vec<String>> {
    let files = generate(root)?;
    let out = root.join(CRATE_DIR);
    if check {
        let files = at_committed_generator(files, &out);
        let findings = compare(&files, &out, CRATE_DIR, "regen")?;
        if findings.is_empty() {
            println!("ok: {CRATE_DIR} is current ({} files)", files.len());
            return Ok(());
        }
        return Err(findings);
    }
    write(&files, &out, "regen")?;
    println!("ok: regenerated {CRATE_DIR} ({} files)", files.len());
    Ok(())
}

/// The normalized crate: every file's path and content, sorted by path.
fn generate(root: &Path) -> Result<Vec<(String, String)>, Vec<String>> {
    let schema = root.join(SCHEMA_ENTRY);
    // The generator's own `gen schema` defaults; the schema names no
    // context handlers.
    let extensions = Extensions::standard().with_resolver(LAYERED);
    let tree = kdlith_codegen::generate_schema(
        &[schema.as_path()],
        &extensions,
        Some(CRATE_NAME),
        ReadOptions::new(),
        Packaging::Sibling,
    )
    .map_err(|error| vec![format!("regen: generation failed: {error}")])?;
    normalize(&tree)
}

fn normalize(tree: &GeneratedTree) -> Result<Vec<(String, String)>, Vec<String>> {
    let mut files = Vec::with_capacity(tree.file_count());
    for path in tree.paths() {
        let content = tree.file(path).ok_or_else(|| {
            vec![format!(
                "regen: the generated tree lists {path} without content"
            )]
        })?;
        let content = if path == MANIFEST {
            normalize_manifest(content).map_err(|reason| vec![format!("regen: {reason}")])?
        } else if path.ends_with(".rs") {
            rustfmt(content).map_err(|reason| vec![format!("regen: {path}: {reason}")])?
        } else {
            content.to_owned()
        };
        files.push((path.to_owned(), content));
    }
    Ok(files)
}

fn normalize_manifest(text: &str) -> Result<String, String> {
    if text.matches(SIBLING_LINTS).count() != 1 {
        return Err("the generated manifest no longer carries one sibling lints table".to_owned());
    }
    let text = text.replacen(SIBLING_LINTS, WORKSPACE_LINTS, 1);
    let mut out = String::with_capacity(text.len());
    let mut rewritten = 0;
    for line in text.lines() {
        if let Some(name) = sibling_dependency(line) {
            out.push_str(&format!("kdlith-{name} = {{ workspace = true }}"));
            rewritten += 1;
        } else if line.contains("path =") {
            return Err(format!(
                "the generated manifest has an unexpected path line: {line}"
            ));
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    if rewritten == 0 {
        return Err("the generated manifest names no sibling kdlith dependency".to_owned());
    }
    Ok(out)
}

/// The generated files rewritten as the committed generator would
/// have written them: the manifest's generator line and, when it
/// names that version, the crate version take their committed
/// spellings; anything else compares as written.
fn at_committed_generator(files: Vec<(String, String)>, out: &Path) -> Vec<(String, String)> {
    let Some(committed) = fs::read_to_string(out.join(OUTPUT_MANIFEST))
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|line| line.starts_with(GENERATOR_LINE))
                .map(str::to_owned)
        })
    else {
        return files;
    };
    let recorded = committed[GENERATOR_LINE.len()..].to_owned();
    let committed_version = fs::read_to_string(out.join(MANIFEST))
        .ok()
        .and_then(|text| package_version(&text).map(str::to_owned));
    files
        .into_iter()
        .map(|(path, content)| {
            let content = if path == OUTPUT_MANIFEST {
                replace_first(
                    &content,
                    |line| line.starts_with(GENERATOR_LINE),
                    &committed,
                )
            } else if path == MANIFEST && committed_version.as_deref() == Some(recorded.as_str()) {
                let mut in_package = false;
                replace_first(
                    &content,
                    |line| {
                        if line.starts_with('[') {
                            in_package = line == "[package]";
                        }
                        in_package && line.starts_with("version = ")
                    },
                    &format!("version = {recorded}"),
                )
            } else {
                content
            };
            (path, content)
        })
        .collect()
}

/// The quoted `version` value of a manifest's `[package]` table.
fn package_version(text: &str) -> Option<&str> {
    let mut in_package = false;
    for line in text.lines() {
        if line.starts_with('[') {
            in_package = line == "[package]";
        } else if in_package && let Some(value) = line.strip_prefix("version = ") {
            return Some(value);
        }
    }
    None
}

/// `text` with its first line matching `wanted` replaced by `line`.
fn replace_first(text: &str, mut wanted: impl FnMut(&str) -> bool, line: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut replaced = false;
    for piece in text.split_inclusive('\n') {
        if !replaced && wanted(piece.trim_end_matches('\n')) {
            out.push_str(line);
            if piece.ends_with('\n') {
                out.push('\n');
            }
            replaced = true;
        } else {
            out.push_str(piece);
        }
    }
    out
}

/// Format one generated source file with the toolchain's rustfmt, so
/// the committed crate passes the repository's format gate unchanged.
pub(crate) fn rustfmt(source: &str) -> Result<String, String> {
    let mut child = Command::new("rustfmt")
        .args(["--edition", "2024", "--emit", "stdout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("cannot run rustfmt: {error}"))?;
    child
        .stdin
        .take()
        .ok_or("rustfmt has no stdin")?
        .write_all(source.as_bytes())
        .map_err(|error| format!("cannot feed rustfmt: {error}"))?;
    let output = child
        .wait_with_output()
        .map_err(|error| format!("rustfmt did not finish: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "rustfmt failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| "rustfmt wrote non-UTF-8 output".to_owned())
}

/// The crate directory name of a `kdlith-<name> = { path = "../<name>" }`
/// line.
fn sibling_dependency(line: &str) -> Option<&str> {
    let (key, value) = line.split_once(" = ")?;
    let name = key.strip_prefix("kdlith-")?;
    (value == format!("{{ path = \"../{name}\" }}")).then_some(name)
}

/// Findings for every file that is missing, differs, or is not part of
/// the generated set. The output directory is wholly generated; `shown`
/// is how findings name it and `task` prefixes them.
pub(crate) fn compare(
    files: &[(String, String)],
    out: &Path,
    shown: &str,
    task: &str,
) -> Result<Vec<String>, Vec<String>> {
    let mut findings = Vec::new();
    for (path, content) in files {
        match fs::read(out.join(path)) {
            Ok(bytes) if bytes != content.as_bytes() => {
                findings.push(format!(
                    "{task}: {shown}/{path} differs from the generated file"
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                findings.push(format!("{task}: {shown}/{path} is missing"));
            }
            Err(error) => {
                return Err(vec![format!("{task}: cannot read {shown}/{path}: {error}")]);
            }
        }
    }
    let generated: BTreeSet<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
    for path in present(out, task)? {
        if !generated.contains(path.as_str()) {
            findings.push(format!("{task}: {shown}/{path} is not generated"));
        }
    }
    Ok(findings)
}

/// Replace the output directory's contents with the generated files.
pub(crate) fn write(files: &[(String, String)], out: &Path, task: &str) -> Result<(), Vec<String>> {
    let generated: BTreeSet<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
    for path in present(out, task)? {
        if !generated.contains(path.as_str()) {
            remove(&out.join(&path), task)?;
        }
    }
    for (path, content) in files {
        let target = out.join(path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|error| io_failure(task, parent, &error))?;
        }
        fs::write(&target, content).map_err(|error| io_failure(task, &target, &error))?;
    }
    Ok(())
}

fn remove(path: &Path, task: &str) -> Result<(), Vec<String>> {
    fs::remove_file(path).map_err(|error| io_failure(task, path, &error))
}

/// Every regular file under `dir`, as a `/`-separated relative path,
/// sorted. An absent directory holds nothing.
fn present(dir: &Path, task: &str) -> Result<BTreeSet<String>, Vec<String>> {
    let mut found = BTreeSet::new();
    let mut pending: Vec<PathBuf> = vec![dir.to_path_buf()];
    while let Some(current) = pending.pop() {
        let entries = match fs::read_dir(&current) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && current == dir => {
                return Ok(found);
            }
            Err(error) => return Err(io_failure(task, &current, &error)),
        };
        for entry in entries {
            let entry = entry.map_err(|error| io_failure(task, &current, &error))?;
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|error| io_failure(task, &path, &error))?;
            if kind.is_dir() {
                pending.push(path);
                continue;
            }
            let relative = path.strip_prefix(dir).map_err(|_| {
                vec![format!(
                    "{task}: {} escapes {}",
                    path.display(),
                    dir.display()
                )]
            })?;
            let parts: Vec<String> = relative
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect();
            found.insert(parts.join("/"));
        }
    }
    Ok(found)
}

fn io_failure(task: &str, path: &Path, error: &std::io::Error) -> Vec<String> {
    vec![format!("{task}: cannot use {}: {error}", path.display())]
}
