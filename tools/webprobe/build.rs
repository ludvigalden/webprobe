//! Present relmap's version of the webprobe binary when relmap is
//! found; without it the build still succeeds on the Cargo version. A
//! relmap that is found but fails fails the build.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const COMPONENT: &str = "tools/webprobe";

fn main() {
    println!("cargo::rerun-if-env-changed=RELMAP_BIN");
    println!("cargo::rerun-if-env-changed=PATH");
    let Some(relmap) = locate() else {
        fallback("relmap was not found (set RELMAP_BIN or put relmap on PATH)");
        return;
    };
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let root = manifest.join("../..");
    if !root.join("map").is_dir() || !root.join("changelog").is_dir() {
        fallback("the source tree has no map/ and changelog/ for relmap to read");
        return;
    }
    let root = fs::canonicalize(&root).unwrap_or(root);
    watch(&root, &relmap);

    let output = Command::new(&relmap)
        .args(["version", COMPONENT, "--root"])
        .arg(&root)
        .output()
        .unwrap_or_else(|e| panic!("cannot run {relmap:?}: {e}"));
    assert!(
        output.status.success(),
        "relmap version {COMPONENT} failed ({}):\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let presented = String::from_utf8(output.stdout).expect("relmap prints UTF-8");
    let presented = presented.trim();
    assert!(
        !presented.is_empty() && !presented.contains(char::is_whitespace),
        "relmap version {COMPONENT} printed no single version: {presented:?}"
    );
    println!("cargo::rustc-env=WEBPROBE_PRESENTED_VERSION={presented}");
}

/// `RELMAP_BIN` when set and non-empty, nothing when set empty, else
/// the first executable `relmap` on `PATH`. A `RELMAP_BIN` that names
/// no executable file fails the build.
fn locate() -> Option<PathBuf> {
    if let Some(named) = env::var_os("RELMAP_BIN") {
        if named.is_empty() {
            return None;
        }
        let path = PathBuf::from(named);
        assert!(
            executable(&path),
            "RELMAP_BIN names no executable file: {path:?}"
        );
        return Some(path);
    }
    env::split_paths(&env::var_os("PATH")?)
        .map(|dir| dir.join("relmap"))
        .find(|candidate| executable(candidate))
}

fn executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// Rebuild when the declarations, relmap itself, or the commit the
/// presented version is judged at change.
fn watch(root: &Path, relmap: &Path) {
    for path in [
        root.join("map"),
        root.join("changelog"),
        relmap.to_path_buf(),
    ] {
        println!("cargo::rerun-if-changed={}", path.display());
    }
    let git = root.join(".git");
    let head = git.join("HEAD");
    let Ok(text) = fs::read_to_string(&head) else {
        return;
    };
    println!("cargo::rerun-if-changed={}", head.display());
    if let Some(name) = text.trim().strip_prefix("ref: ") {
        for path in [git.join(name), git.join("packed-refs")] {
            if path.is_file() {
                println!("cargo::rerun-if-changed={}", path.display());
            }
        }
    }
}

fn fallback(reason: &str) {
    println!(
        "cargo::warning={reason}; webprobe presents the Cargo version {}",
        env::var("CARGO_PKG_VERSION").unwrap_or_default()
    );
}
