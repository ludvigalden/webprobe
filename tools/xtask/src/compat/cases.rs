//! The check's cases: small trees, each laid over a copy of a base tree,
//! with the steps run over it and the outcome each step must have.
//!
//! Each directory under the cases directory but `base` holds a
//! `case.txt` and optionally a `tree/`, laid over a copy of `base/`
//! before the first line runs. `case.txt` holds, one per line, in order:
//!
//! - `remove PATH`: take a file or directory out of the tree;
//! - `apply DIR`: lay the case's directory DIR over the tree;
//! - `commit`: commit the tree to a git repository at its root (made on
//!   first use) and point `origin/main` at that commit, so the growth
//!   guard has a base;
//! - a step: `check pass|fail`, `update pass|refuse` or
//!   `init pass|refuse`;
//! - `finding TEXT` or `note TEXT`: a finding, or a note, of the step
//!   before contains TEXT.

use std::fs;
use std::path::Path;
use std::process::Command;

use super::{Mode, evaluate};

/// Run every case under `dir`, printing `case NAME ok|FAIL`.
pub(crate) fn cases(dir: &Path) -> Result<(), Vec<String>> {
    let base = dir.join("base");
    let mut names: Vec<String> = fs::read_dir(dir)
        .map_err(|error| vec![format!("compat: cannot read {}: {error}", dir.display())])?
        .flatten()
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name != "base")
        .collect();
    names.sort();
    if names.is_empty() {
        return Err(vec![format!("compat: {} holds no cases", dir.display())]);
    }
    let scratch = std::env::temp_dir().join(format!("xtask-compat-cases-{}", std::process::id()));
    // A run before this one with the same process id may have left its
    // trees behind; a case starts from nothing.
    if scratch.exists() {
        fs::remove_dir_all(&scratch).map_err(|error| {
            vec![format!(
                "compat: cannot clear {}: {error}",
                scratch.display()
            )]
        })?;
    }
    let mut failed = Vec::new();
    for name in &names {
        let tree = scratch.join(name);
        let case = dir.join(name);
        let outcome = copy(&base, &tree)
            .and_then(|()| {
                let overlay = case.join("tree");
                if overlay.is_dir() {
                    copy(&overlay, &tree)
                } else {
                    Ok(())
                }
            })
            .and_then(|()| one(&case, &tree));
        match outcome {
            Ok(log) => {
                println!("case {name} ok");
                log.iter().for_each(|line| println!("    {line}"));
            }
            Err(reason) => {
                println!("case {name} FAIL {reason}");
                failed.push(format!("compat: case {name}: {reason}"));
            }
        }
    }
    let _ = fs::remove_dir_all(&scratch);
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed)
    }
}

/// Run one case's lines over `tree`; the log is each step's findings
/// and notes.
fn one(case: &Path, tree: &Path) -> Result<Vec<String>, String> {
    let file = case.join("case.txt");
    let text = fs::read_to_string(&file)
        .map_err(|error| format!("cannot read {}: {error}", file.display()))?;
    let mut log = Vec::new();
    let mut last: Option<(String, Vec<String>, Vec<String>)> = None;
    let mut steps = 0;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        let rest = rest.trim();
        match word {
            "remove" => {
                let path = tree.join(rest);
                let removed = if path.is_dir() {
                    fs::remove_dir_all(&path)
                } else {
                    fs::remove_file(&path)
                };
                removed.map_err(|error| format!("remove {rest}: {error}"))?;
            }
            "apply" => copy(&case.join(rest), tree)?,
            "commit" => commit(tree)?,
            "check" | "update" | "init" => {
                let mode = match word {
                    "check" => Mode::Check,
                    "update" => Mode::Update,
                    _ => Mode::Init,
                };
                let want_ok = match rest {
                    "pass" => true,
                    "fail" if mode == Mode::Check => false,
                    "refuse" if mode != Mode::Check => false,
                    _ => return Err(format!("`{line}` is not a step")),
                };
                steps += 1;
                let outcome = evaluate(tree, mode);
                let passed = outcome.findings.is_empty();
                for finding in &outcome.findings {
                    log.push(format!("{word}: {finding}"));
                }
                for note in &outcome.notes {
                    log.push(format!("{word}: note: {note}"));
                }
                if passed != want_ok {
                    let got = if passed { "passed" } else { "failed" };
                    return Err(format!(
                        "step {steps} `{line}` {got}{}",
                        if passed {
                            String::new()
                        } else {
                            format!(": {}", outcome.findings.join(" | "))
                        }
                    ));
                }
                if passed {
                    log.push(format!("{word}: passed"));
                }
                last = Some((line.to_owned(), outcome.findings, outcome.notes));
            }
            "finding" | "note" => {
                let Some((step, findings, notes)) = &last else {
                    return Err(format!("`{word}` before any step"));
                };
                let pool = if word == "finding" { findings } else { notes };
                if !pool.iter().any(|item| item.contains(rest)) {
                    return Err(format!("no {word} of `{step}` contains `{rest}`"));
                }
            }
            _ => return Err(format!("`{line}` is not a case line")),
        }
    }
    if steps == 0 {
        return Err("the case runs no step".to_owned());
    }
    Ok(log)
}

/// Commit the tree, in a repository of its own, and point `origin/main`
/// at the commit. The identity, hooks and signing of the host are kept
/// out.
fn commit(tree: &Path) -> Result<(), String> {
    let git = |args: &[&str]| -> Result<(), String> {
        let output = Command::new("git")
            .arg("-C")
            .arg(tree)
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.name=compat-cases",
                "-c",
                "user.email=compat-cases@example.test",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .map_err(|error| format!("git {}: {error}", args.join(" ")))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "git {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    };
    if !tree.join(".git").exists() {
        git(&["init", "--quiet"])?;
    }
    git(&["add", "--all"])?;
    git(&[
        "commit",
        "--quiet",
        "--no-verify",
        "--allow-empty",
        "-m",
        "base",
    ])?;
    git(&["update-ref", "refs/remotes/origin/main", "HEAD"])
}

/// Copy `from` into `to`, recursively, over what `to` holds.
fn copy(from: &Path, to: &Path) -> Result<(), String> {
    fs::create_dir_all(to).map_err(|error| format!("cannot create {}: {error}", to.display()))?;
    let entries =
        fs::read_dir(from).map_err(|error| format!("cannot read {}: {error}", from.display()))?;
    for entry in entries.flatten() {
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)
                .map_err(|error| format!("cannot copy {}: {error}", entry.path().display()))?;
        }
    }
    Ok(())
}
