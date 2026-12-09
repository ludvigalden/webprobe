//! Generate the carried library relmap serves the browsers from, out of
//! the browser manifest, and present relmap's version of the webprobe
//! binary when relmap is found; without relmap the build still succeeds
//! on the Cargo version. A relmap that is found but fails fails the
//! build. The version the binary prints for `--version` also names the
//! git commit built from, as SemVer build metadata, when the source
//! tree is a git work tree; the presented version itself, which goes
//! into cache keys and the JSON forms, stays free of it.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "src/browsers/layout.rs"]
mod layout;

const COMPONENT: &str = "tools/webprobe";
const MANIFEST: &str = "browsers.manifest.json";
/// The carried library under `OUT_DIR`, embedded by `browsers::served`.
const LIBRARY: &str = "relmap-library.kdl";

fn main() {
    library();
    println!("cargo::rerun-if-env-changed=RELMAP_BIN");
    println!("cargo::rerun-if-env-changed=PATH");
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let root = manifest.join("../..");
    let root = fs::canonicalize(&root).unwrap_or(root);
    watch_head(&root);
    let Some(relmap) = locate() else {
        fallback(
            "relmap was not found (set RELMAP_BIN or put relmap on PATH)",
            &root,
        );
        return;
    };
    if !root.join("map").is_dir() || !root.join("changelog").is_dir() {
        fallback(
            "the source tree has no map/ and changelog/ for relmap to read",
            &root,
        );
        return;
    }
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
    if let Some(named) = with_commit(presented, &root) {
        println!("cargo::rustc-env=WEBPROBE_BUILD_VERSION={named}");
    }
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

/// Rebuild when the declarations or relmap itself change.
fn watch(root: &Path, relmap: &Path) {
    for path in [
        root.join("map"),
        root.join("changelog"),
        relmap.to_path_buf(),
    ] {
        println!("cargo::rerun-if-changed={}", path.display());
    }
}

/// Rebuild when the commit checked out changes: HEAD, its reflog (a
/// pull that creates a ref packed away before moves no file else), the
/// ref HEAD names, its directory and the packed refs, wherever git
/// keeps them (in a linked work tree `.git` is a file).
fn watch_head(root: &Path) {
    let mut paths = vec![
        git(root, &["rev-parse", "--git-path", "HEAD"]),
        git(root, &["rev-parse", "--git-path", "logs/HEAD"]),
        git(root, &["rev-parse", "--git-path", "packed-refs"]),
    ];
    if let Some(name) = git(root, &["symbolic-ref", "-q", "HEAD"]) {
        let file = git(root, &["rev-parse", "--git-path", &name]);
        paths.push(file.as_ref().and_then(|file| {
            root.join(file)
                .parent()
                .map(|dir| dir.display().to_string())
        }));
        paths.push(file);
    }
    for path in paths.into_iter().flatten() {
        let path = root.join(path);
        if path.exists() {
            println!("cargo::rerun-if-changed={}", path.display());
        }
    }
}

/// `git <args>` in `root`: its first output line on success, nothing
/// when git is missing, `root` is no work tree, or the command fails.
fn git(root: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let line = text.lines().next()?.trim();
    (!line.is_empty()).then(|| line.to_owned())
}

/// The commit `root` is at, as twelve hex digits: HEAD of the
/// repository whose top level is `root` itself, never an enclosing
/// one (a crate unpacked under `~/.cargo/registry` inside a dotfiles
/// repository). It names HEAD and does not reflect uncommitted changes.
fn commit(root: &Path) -> Option<String> {
    let top = fs::canonicalize(git(root, &["rev-parse", "--show-toplevel"])?).ok()?;
    if top != fs::canonicalize(root).ok()? {
        return None;
    }
    let head = git(root, &["rev-parse", "HEAD"])?;
    let sha = head.get(..12)?;
    sha.bytes()
        .all(|b| b.is_ascii_hexdigit())
        .then(|| sha.to_owned())
}

/// `version` with the commit `root` is at appended as SemVer build
/// metadata: `+g<sha>`, or `.g<sha>` after metadata the version
/// already has. Nothing when there is no commit to name.
fn with_commit(version: &str, root: &Path) -> Option<String> {
    let sha = commit(root)?;
    let sep = if version.contains('+') { ".g" } else { "+g" };
    Some(format!("{version}{sep}{sha}"))
}

fn fallback(reason: &str, root: &Path) {
    let cargo = env::var("CARGO_PKG_VERSION").unwrap_or_default();
    println!("cargo::warning={reason}; webprobe presents the Cargo version {cargo}");
    if let Some(named) = with_commit(&cargo, root) {
        println!("cargo::rustc-env=WEBPROBE_BUILD_VERSION={named}");
    }
}

/// Write the carried library: one tool per manifest kind, one recipe per
/// manifest entry, the entry's `url`, `sha256` and `size` as the recipe's
/// `fetch`, `sha256` and `bytes`, so the manifest stays the one place the
/// pins live. A manifest this cannot render fails the build.
fn library() {
    println!("cargo::rerun-if-changed={MANIFEST}");
    println!("cargo::rerun-if-changed=src/browsers/layout.rs");
    let text = fs::read_to_string(MANIFEST).unwrap_or_else(|e| panic!("{MANIFEST}: {e}"));
    let manifest: serde_json::Value =
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{MANIFEST}: {e}"));
    let entries = manifest["entries"]
        .as_array()
        .unwrap_or_else(|| panic!("{MANIFEST}: no entries"));
    let field = |entry: &serde_json::Value, key: &str| -> String {
        entry[key]
            .as_str()
            .unwrap_or_else(|| panic!("{MANIFEST}: an entry has no string {key}"))
            .to_owned()
    };
    let mut kinds: Vec<String> = Vec::new();
    for entry in entries {
        let kind = field(entry, "kind");
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    let mut out = format!(
        "// Generated by webprobe's build from tools/webprobe/{MANIFEST}: one tool per\n\
         // kind, one recipe per pinned build. webprobe passes it to\n\
         // `relmap tools path --library -`; `webprobe relmap-library` prints it.\n\
         profile {} layer=ecosystem {{\n",
        layout::LIBRARY_PROFILE
    );
    for kind in &kinds {
        let tool = layout::tool(kind).unwrap_or_else(|| panic!("{MANIFEST}: kind {kind}"));
        let _ = writeln!(out, "    tool {tool} {{");
        let _ = writeln!(out, "        about {}", quoted(about(kind)));
        let _ = writeln!(out, "        versions recipes");
        for entry in entries.iter().filter(|entry| field(entry, "kind") == *kind) {
            let (os, arch) = (field(entry, "os"), field(entry, "arch"));
            let version = field(entry, "version");
            let size = entry["size"]
                .as_u64()
                .unwrap_or_else(|| panic!("{MANIFEST}: an entry has no size"));
            let binary = layout::binary(kind, &os, &arch)
                .unwrap_or_else(|| panic!("{MANIFEST}: no layout for {kind} {os}-{arch}"));
            let Some(name) = layout::served_bin(kind, &os, &arch) else {
                let _ = writeln!(
                    out,
                    "        // Not served: {kind} {version} for {os}-{arch}, whose executable \
                     `{binary}` has no name relmap takes."
                );
                continue;
            };
            let unpacks = kind != "lightpanda";
            let _ = writeln!(
                out,
                "        provide recipe when=\"version = {version} and os {os} and arch {arch}\" {{"
            );
            let target = if unpacks {
                String::new()
            } else {
                format!(" as={}", quoted(&binary))
            };
            let _ = writeln!(
                out,
                "            fetch {}{target} {{",
                quoted(&field(entry, "url"))
            );
            let _ = writeln!(
                out,
                "                sha256 {}",
                quoted(&field(entry, "sha256"))
            );
            let _ = writeln!(out, "                bytes {size}");
            let _ = writeln!(out, "            }}");
            if unpacks {
                let _ = writeln!(out, "            unpack unzip");
            }
            let _ = writeln!(out, "            bin {name} {}", quoted(&binary));
            let _ = writeln!(out, "        }}");
        }
        let _ = writeln!(out, "    }}");
    }
    out.push_str("}\n");
    let dir = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets it"));
    fs::write(dir.join(LIBRARY), out).unwrap_or_else(|e| panic!("{LIBRARY}: {e}"));
}

/// What the tool is, for its `about`. The library declares no version
/// probe: serving never runs one, and the build's identity is its
/// download's digest.
fn about(kind: &str) -> &'static str {
    match kind {
        "chromium" => "Chrome for Testing, webprobe's full-class chromium",
        "headless-shell" => "Chrome for Testing's headless shell, webprobe's shell variant",
        "lightpanda" => "lightpanda, webprobe's light-class browser",
        "firefox" => "playwright's Firefox build, webprobe's firefox engine",
        "webkit" => "playwright's WebKit build, webprobe's webkit engine",
        other => panic!("{MANIFEST}: no description for kind {other}"),
    }
}

/// A KDL quoted string.
fn quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
