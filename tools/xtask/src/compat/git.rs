//! The lock as the base branch holds it, for the growth guard.
//!
//! The base is the merge-base of `HEAD` with `origin/main`. When there
//! is no such ref to compare with (git missing, the root not the top of
//! a checkout, `origin/main` not fetched: an export, a fresh clone of a
//! branch, a shallow CI checkout), the guard is skipped and says so in a
//! note, and the rest of the check stands. When `origin/main` is there
//! and still cannot be read (no merge-base, a failing `git show`), the
//! guard fails closed: the comparison it was meant to make was
//! available and did not happen.

use std::path::Path;
use std::process::Command;

use super::LOCK;

/// The base lock, or why there is none.
pub(super) enum Base {
    /// No base to compare with; the note says why.
    Skipped(String),
    /// The base holds no lock yet: this change creates it.
    Absent(String),
    /// The base's lock: its abbreviated commit and its text.
    Lock { at: String, text: String },
    /// A base exists and could not be read.
    Unreadable(String),
}

pub(super) fn base(root: &Path) -> Base {
    // The repository is the one at `root`, whatever a hook or caller
    // exported.
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .output()
    };
    let top = match git(&["rev-parse", "--show-toplevel"]) {
        Err(error) => return Base::Skipped(format!("git is not available ({error})")),
        Ok(output) if !output.status.success() => {
            return Base::Skipped(format!("{} is not in a git checkout", root.display()));
        }
        Ok(output) => String::from_utf8_lossy(&output.stdout).trim().to_owned(),
    };
    let same = match (Path::new(&top).canonicalize(), root.canonicalize()) {
        (Ok(top), Ok(root)) => top == root,
        _ => false,
    };
    if !same {
        return Base::Skipped(format!(
            "{} is not the top of its git checkout",
            root.display()
        ));
    }
    let known = git(&[
        "rev-parse",
        "--verify",
        "--quiet",
        "refs/remotes/origin/main^{commit}",
    ]);
    if !known.is_ok_and(|output| output.status.success()) {
        return Base::Skipped("origin/main is not fetched".to_owned());
    }
    let base = match git(&["merge-base", "HEAD", "refs/remotes/origin/main"]) {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        }
        Ok(output) => {
            return Base::Unreadable(format!(
                "origin/main is fetched but its merge-base with HEAD cannot be read: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Err(error) => return Base::Unreadable(format!("git merge-base failed: {error}")),
    };
    let short: String = base.chars().take(12).collect();
    let listed = match git(&["ls-tree", "--name-only", &base, "--", LOCK]) {
        Ok(output) if output.status.success() => output.stdout,
        _ => {
            return Base::Unreadable(format!("the tree of the merge-base {short} cannot be read"));
        }
    };
    if listed.iter().all(u8::is_ascii_whitespace) {
        return Base::Absent(short);
    }
    match git(&["show", &format!("{base}:{LOCK}")]) {
        Ok(output) if output.status.success() => Base::Lock {
            at: format!("the merge-base {short} with origin/main"),
            text: String::from_utf8_lossy(&output.stdout).into_owned(),
        },
        _ => Base::Unreadable(format!("{LOCK} at the merge-base {short} cannot be read")),
    }
}
