//! The dependency-boundary check over `Cargo.lock`: kdlith from one git
//! source, its main branch, no path dependency outside the workspace, no forbidden
//! dependency, and no native-only crate under the portable vet library. The assertions are listed in this crate's README.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

const KDLITH_REPOSITORY: &str = "https://github.com/ludvigalden/kdlith";
/// The branch kdlith is taken from: every ludvigalden repository takes
/// another's from its main branch.
const KDLITH_BRANCH: &str = "main";
const FORBIDDEN: [&str; 2] = ["vista", "playwright"];
/// The package that ships; nothing under `tests/` may reach it.
const SHIPPED: &str = "webprobe";
/// The packages an embedding host builds for any target, WASI
/// included: what they reach must hold no native-only crate.
const PORTABLE: [&str; 2] = ["webprobe-vet", "webprobe-plan"];
/// The native-only crates: browsers, leases, subprocesses, sockets and
/// the C library.
const NATIVE: [&str; 6] = [
    "webprobe-driver",
    "webprobe-lease",
    "webprobe-provider",
    "webprobe-ext",
    "libc",
    "ureq",
];
/// Dependency edges the lock lists without their target condition, and
/// that a portable build never takes: `cpufeatures` reads CPU features
/// through `libc` on aarch64 Linux and Apple targets only, and
/// `kdlith-runtime` opens a confined path through `rustix` on Linux and
/// Android only (WASI has a preopen-backed host of its own).
const TARGET_GATED: [(&str, &str); 2] = [("cpufeatures", "libc"), ("kdlith-runtime", "rustix")];

/// Run every assertion and report every violation found.
pub(crate) fn run(root: &Path) -> Result<(), Vec<String>> {
    let read = |path: &Path| {
        fs::read_to_string(path).map_err(|error| {
            vec![format!(
                "lockcheck: cannot read {}: {error}",
                path.display()
            )]
        })
    };
    let lock = read(&root.join("Cargo.lock"))?;
    let manifest = read(&root.join("Cargo.toml"))?;
    let members = members(&manifest)?;
    let mut findings = Vec::new();

    if kdlith_from_main(&manifest, &mut findings) {
        git_sources(&lock, &mut findings);
    }

    let mut member_names = BTreeSet::new();
    let mut test_tools = BTreeSet::new();
    for member in &members {
        let dir = root.join(member);
        let text = read(&dir.join("Cargo.toml"))?;
        match package_name(&text) {
            Some(name) => {
                if member.starts_with("tests/") {
                    test_tools.insert(name.clone());
                }
                member_names.insert(name);
            }
            None => findings.push(format!("lockcheck: {member}/Cargo.toml names no package")),
        }
        path_dependencies(root, &dir, member, &text, &mut findings);
    }
    for package in packages(&lock) {
        if package.source.is_none() && !member_names.contains(&package.name) {
            findings.push(format!(
                "lockcheck: {} {} is a path dependency outside the workspace",
                package.name, package.version
            ));
        }
    }

    shipped_closure(&lock, &test_tools, &mut findings);
    portable_closure(&lock, &mut findings);

    let lowered = lock.to_lowercase();
    for word in FORBIDDEN {
        if lowered.contains(word) {
            findings.push(format!("lockcheck: Cargo.lock mentions `{word}`"));
        }
    }

    if findings.is_empty() {
        println!(
            "ok: Cargo.lock admits only {KDLITH_REPOSITORY} from one source, branch {KDLITH_BRANCH}"
        );
        Ok(())
    } else {
        Err(findings)
    }
}

/// The shipped binary's dependency closure holds no test tool, so
/// nothing a fixture suite drives can reach a release.
fn shipped_closure(lock: &str, test_tools: &BTreeSet<String>, findings: &mut Vec<String>) {
    let packages = packages(lock);
    if !packages.iter().any(|package| package.name == SHIPPED) {
        findings.push(format!("lockcheck: Cargo.lock has no `{SHIPPED}` package"));
        return;
    }
    let mut reached = BTreeSet::new();
    let mut stack = vec![SHIPPED.to_owned()];
    while let Some(name) = stack.pop() {
        if !reached.insert(name.clone()) {
            continue;
        }
        for package in packages.iter().filter(|package| package.name == name) {
            stack.extend(package.dependencies.iter().cloned());
        }
    }
    for tool in test_tools.intersection(&reached) {
        findings.push(format!(
            "lockcheck: `{SHIPPED}` depends on the test tool `{tool}`"
        ));
    }
}

/// The portable packages' dependency closures hold no native-only
/// crate, past the edges a portable target never takes. A finding names
/// the path that reaches the crate.
fn portable_closure(lock: &str, findings: &mut Vec<String>) {
    let packages = packages(lock);
    for root in PORTABLE {
        if !packages.iter().any(|package| package.name == root) {
            findings.push(format!("lockcheck: Cargo.lock has no `{root}` package"));
            continue;
        }
        // Breadth first, so the path a finding names is a shortest one.
        let mut via: BTreeMap<String, Option<String>> = BTreeMap::new();
        via.insert(root.to_owned(), None);
        let mut queue = VecDeque::from([root.to_owned()]);
        while let Some(name) = queue.pop_front() {
            for package in packages.iter().filter(|package| package.name == name) {
                for dependency in &package.dependencies {
                    let gated = TARGET_GATED
                        .iter()
                        .any(|(from, to)| *from == name && to == dependency);
                    if gated || via.contains_key(dependency) {
                        continue;
                    }
                    via.insert(dependency.clone(), Some(name.clone()));
                    queue.push_back(dependency.clone());
                }
            }
        }
        for native in NATIVE {
            if !via.contains_key(native) {
                continue;
            }
            let mut path = vec![native.to_owned()];
            while let Some(Some(parent)) = path.last().and_then(|name| via.get(name)) {
                path.push(parent.clone());
            }
            path.reverse();
            findings.push(format!(
                "lockcheck: `{root}` must build without native crates, but reaches `{native}` \
                 ({})",
                path.join(" -> ")
            ));
        }
    }
}

/// Whether every git dependency in the root manifest is kdlith from
/// its main branch, the one source kdlith comes from: a `rev`, a `tag`
/// or another branch would be a second source of it in a build that
/// also links a crate taking kdlith from main.
fn kdlith_from_main(manifest: &str, findings: &mut Vec<String>) -> bool {
    let mut any = false;
    let mut all = true;
    for line in manifest.lines().filter(|line| line.contains("git =")) {
        any = true;
        let git = quoted_value(line, "git");
        let branch = quoted_value(line, "branch");
        let pinned = quoted_value(line, "rev").is_some() || quoted_value(line, "tag").is_some();
        if git != Some(KDLITH_REPOSITORY) || branch != Some(KDLITH_BRANCH) || pinned {
            findings.push(format!(
                "lockcheck: Cargo.toml git dependency is not kdlith from branch \"{KDLITH_BRANCH}\": {line}"
            ));
            all = false;
        }
    }
    if !any {
        findings.push("lockcheck: Cargo.toml takes no kdlith git dependency".to_owned());
    }
    any && all
}

/// `Cargo.lock` holds exactly one git source, kdlith's main branch at
/// the full commit it resolved.
fn git_sources(lock: &str, findings: &mut Vec<String>) {
    let sources: BTreeSet<&str> = packages(lock)
        .into_iter()
        .filter_map(|package| package.source)
        .filter(|source| source.starts_with("git+"))
        .collect();
    let prefix = format!("git+{KDLITH_REPOSITORY}?branch={KDLITH_BRANCH}#");
    let one = sources.len() == 1
        && sources.iter().all(|source| {
            source
                .strip_prefix(prefix.as_str())
                .is_some_and(is_full_sha)
        });
    if !one {
        findings.push(format!(
            "lockcheck: Cargo.lock git sources are [{}]; expected exactly one, {prefix}<full commit>",
            sources.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
}

/// Every `path = "..."` in a member manifest must resolve under the
/// workspace root.
fn path_dependencies(
    root: &Path,
    dir: &Path,
    member: &str,
    text: &str,
    findings: &mut Vec<String>,
) {
    let Ok(root) = root.canonicalize() else {
        findings.push(format!("lockcheck: cannot resolve {}", root.display()));
        return;
    };
    for value in text.lines().filter_map(|line| quoted_value(line, "path")) {
        let resolved: PathBuf = dir.join(value);
        match resolved.canonicalize() {
            Ok(resolved) if resolved.starts_with(&root) => {}
            Ok(resolved) => findings.push(format!(
                "lockcheck: {member}/Cargo.toml path {value} resolves outside the workspace to {}",
                resolved.display()
            )),
            Err(error) => findings.push(format!(
                "lockcheck: {member}/Cargo.toml path {value} does not resolve: {error}"
            )),
        }
    }
}

/// The workspace member directories the root manifest lists, on one
/// line or spread over lines up to the closing bracket.
fn members(manifest: &str) -> Result<Vec<String>, Vec<String>> {
    let start = manifest
        .lines()
        .position(|line| line.starts_with("members = ["))
        .ok_or_else(|| vec!["lockcheck: Cargo.toml lists no workspace members".to_owned()])?;
    let mut names = Vec::new();
    for line in manifest.lines().skip(start) {
        names.extend(line.split('"').skip(1).step_by(2).map(str::to_owned));
        if line.contains(']') {
            return Ok(names);
        }
    }
    Err(vec![
        "lockcheck: the workspace members list never closes".to_owned(),
    ])
}

fn package_name(manifest: &str) -> Option<String> {
    manifest
        .lines()
        .find_map(|line| quoted_value(line, "name"))
        .map(str::to_owned)
}

struct Package<'a> {
    name: String,
    version: &'a str,
    source: Option<&'a str>,
    /// Dependency names, without any version or source qualifier.
    dependencies: Vec<String>,
}

/// Every `[[package]]` block of the lock file.
fn packages(lock: &str) -> Vec<Package<'_>> {
    lock.split("[[package]]")
        .skip(1)
        .filter_map(|block| {
            let field = |key| block.lines().find_map(|line| line_value(line, key));
            Some(Package {
                name: field("name")?.to_owned(),
                version: field("version").unwrap_or("?"),
                source: field("source"),
                dependencies: dependencies(block),
            })
        })
        .collect()
}

/// The names in a package block's `dependencies = [ ... ]` list; an
/// entry may carry a version after the name (`"name 1.0"`).
fn dependencies(block: &str) -> Vec<String> {
    let Some(start) = block.find("dependencies = [") else {
        return Vec::new();
    };
    let list = &block[start..];
    let list = &list[..list.find(']').unwrap_or(list.len())];
    list.split('"')
        .skip(1)
        .step_by(2)
        .filter_map(|entry| entry.split_whitespace().next())
        .map(str::to_owned)
        .collect()
}

/// The value of a whole-line `key = "value"` entry.
fn line_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.strip_prefix(key)?
        .strip_prefix(" = \"")?
        .strip_suffix('"')
}

/// The quoted value of `key = "value"` anywhere on the line, as a whole
/// key: inline tables included.
fn quoted_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let pattern = format!("{key} = \"");
    let mut search = 0;
    while let Some(found) = line[search..].find(&pattern) {
        let start = search + found;
        let preceded = line[..start]
            .chars()
            .next_back()
            .is_none_or(|c| matches!(c, ' ' | '{' | ','));
        let rest = &line[start + pattern.len()..];
        if preceded {
            return rest.split('"').next();
        }
        search = start + pattern.len();
    }
    None
}

fn is_full_sha(rev: &str) -> bool {
    rev.len() == 40
        && rev
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
