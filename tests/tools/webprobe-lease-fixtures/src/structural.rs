//! Structural contracts over the lease crate's sources: one guarded
//! deletion site and no rename (never-unlink); file I/O only inside the
//! fence. Planted files prove each scan fires.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::Report;
use crate::scan::{Func, Source, call_args, called, functions, impl_blocks, words};

/// The crate sources the contracts run over.
const LEASE_SOURCES: &str = "pkg/rs/lease/src";
/// The planted-violation and control files.
const STRUCTURAL: &str = "tests/fixtures/lease/structural";

/// Planted sources carry a non-`.rs` suffix so no toolchain ever
/// compiles, formats or lints them.
const PLANTED: &str = ".rs.txt";

/// The single sanctioned deletion site.
const DELETION_SITE: &str = "unlink_record";
/// The guard that must run before any deletion.
const GUARD: &str = "never_unlinked";
/// The single sanctioned cgroup removal, its guard, and the one
/// primitive it may call: `rmdir` cannot discard a populated cgroup.
const CGROUP_SITE: &str = "remove_cgroup";
const CGROUP_GUARD: &str = "not_a_grant_scope";
const CGROUP_DELETER: &str = "remove_dir";

/// Deletion and replacement primitives: a rename onto a lock path
/// swaps its inode exactly like an unlink does.
const DELETERS: &[&str] = &[
    "remove_file",
    "remove_dir",
    "remove_dir_all",
    "unlink",
    "unlinkat",
    "rmdir",
    "rename",
    "renameat",
    "renameat2",
];
const RENAMERS: &[&str] = &["rename", "renameat", "renameat2"];

/// The fence entry points: closures passed to them run under the fence.
const FENCE_ENTRIES: &[&str] = &["fence", "fence_within", "fence_probed"];

/// Blocking or non-file work that must never run inside the fence.
const FORBIDDEN: &[(&str, &str)] = &[
    ("sleep", "sleep"),
    ("park", "sleep"),
    ("park_timeout", "sleep"),
    ("nanosleep", "sleep"),
    ("usleep", "sleep"),
    ("wait", "wait"),
    ("waitpid", "wait"),
    ("wait_timeout", "wait"),
    ("Condvar", "wait"),
    ("recv", "wait"),
    ("recv_timeout", "wait"),
    ("poll", "wait"),
    ("select", "wait"),
    ("epoll_wait", "wait"),
    ("stdin", "wait"),
    ("read_line", "wait"),
    ("kill", "kill"),
    ("killpg", "kill"),
    ("raise", "kill"),
    ("SIGKILL", "kill"),
    ("SIGTERM", "kill"),
    ("spawn", "spawn"),
    ("Command", "spawn"),
    ("fork", "spawn"),
    ("vfork", "spawn"),
    ("posix_spawn", "spawn"),
    ("execv", "spawn"),
    ("execve", "spawn"),
    ("execvp", "spawn"),
    ("net", "network"),
    ("TcpStream", "network"),
    ("TcpListener", "network"),
    ("UdpSocket", "network"),
    ("UnixStream", "network"),
    ("UnixListener", "network"),
    ("UnixDatagram", "network"),
    ("socket", "network"),
    ("connect", "network"),
    ("getaddrinfo", "network"),
];

pub(crate) fn run(report: &mut Report) {
    let sources = match load_dir(Path::new(LEASE_SOURCES), ".rs") {
        Ok(sources) if !sources.is_empty() => sources,
        Ok(_) => {
            report.check(
                "structural-sources",
                Err(format!("no sources under {LEASE_SOURCES}")),
            );
            return;
        }
        Err(why) => {
            report.check("structural-sources", Err(why));
            return;
        }
    };
    report.check(
        "never-unlink-scan",
        never_unlink(&sources).map(|census| {
            println!("  never-unlink: {census}");
        }),
    );
    report.check("never-unlink-guard", guard_behaviour());
    report.check(
        "fence-io-only-scan",
        fence_io_only(&sources).map(|census| {
            println!("  fence-io-only: {census}");
        }),
    );
    report.check("fence-stats-outside-fence", stats_outside(&sources));
    planted(report);
}

fn load_dir(dir: &Path, suffix: &str) -> Result<Vec<Source>, String> {
    let mut paths = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.to_str().is_some_and(|p| p.ends_with(suffix)) {
                paths.push(path);
            }
        }
    }
    paths.sort();
    paths.iter().map(|p| load(p)).collect()
}

fn load(path: &Path) -> Result<Source, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Source::new(path.display().to_string(), raw))
}

fn inside(span: (usize, usize), at: usize) -> bool {
    span.0 <= at && at < span.1
}

/// The never-unlink contract. Returns a census line on success.
fn never_unlink(sources: &[Source]) -> Result<String, String> {
    let mut sites = Vec::new();
    let mut problems = Vec::new();
    for src in sources {
        let site: Vec<Func> = functions(src)
            .into_iter()
            .filter(|f| f.name == DELETION_SITE)
            .collect();
        let cgroup_site: Vec<Func> = functions(src)
            .into_iter()
            .filter(|f| f.name == CGROUP_SITE)
            .collect();
        for word in DELETERS {
            for at in words(&src.code, word, 0, src.code.len()) {
                // A declaration of the guard or site is not a call.
                if is_definition(&src.code, at) {
                    continue;
                }
                let line = src.line(at);
                if RENAMERS.contains(word) {
                    problems.push(format!(
                        "{}:{line}: {word} (the crate never renames)",
                        src.name
                    ));
                    continue;
                }
                if let Some(f) = site.iter().find(|f| inside(f.body, at)) {
                    sites.push((src, f.clone(), at, GUARD));
                } else if let Some(f) = cgroup_site.iter().find(|f| inside(f.body, at)) {
                    if *word == CGROUP_DELETER {
                        sites.push((src, f.clone(), at, CGROUP_GUARD));
                    } else {
                        problems.push(format!(
                            "{}:{line}: {word} inside {CGROUP_SITE}, which may only {CGROUP_DELETER}",
                            src.name
                        ));
                    }
                } else {
                    problems.push(format!(
                        "{}:{line}: {word} outside the deletion sites {DELETION_SITE} and {CGROUP_SITE}",
                        src.name
                    ));
                }
            }
        }
    }
    let site_fns: BTreeSet<(String, usize)> = sources
        .iter()
        .flat_map(|src| {
            functions(src)
                .into_iter()
                .filter(|f| f.name == DELETION_SITE)
                .map(|f| (src.name.clone(), f.body.0))
        })
        .collect();
    if site_fns.len() != 1 {
        problems.push(format!(
            "expected exactly one {DELETION_SITE}, found {}",
            site_fns.len()
        ));
    }
    let cgroup_sites = sources
        .iter()
        .map(|src| {
            functions(src)
                .into_iter()
                .filter(|f| f.name == CGROUP_SITE)
                .count()
        })
        .sum::<usize>();
    if cgroup_sites > 1 {
        problems.push(format!(
            "expected at most one {CGROUP_SITE}, found {cgroup_sites}"
        ));
    }
    if sites.is_empty() && problems.is_empty() {
        problems.push(format!(
            "{DELETION_SITE} deletes nothing: the scan is vacuous"
        ));
    }
    for (src, f, at, guard_name) in &sites {
        let guard = words(&src.code, guard_name, f.body.0, *at);
        let Some(&g) = guard.first() else {
            problems.push(format!(
                "{}:{}: deletion before the {guard_name} guard",
                src.name,
                src.line(*at)
            ));
            continue;
        };
        // The guard's branch must refuse: `if <guard>(..) { return Err`.
        let guarded = &src.code[f.body.0..g];
        let branch_end = src.code[g..*at].find('}').map(|p| g + p).unwrap_or(*at);
        let branch = &src.code[g..branch_end];
        if !guarded.trim_end().ends_with("if") || !branch.contains("return Err") {
            problems.push(format!(
                "{}:{}: the {guard_name} guard does not refuse before the deletion",
                src.name,
                src.line(g)
            ));
        }
    }
    if problems.is_empty() {
        Ok(format!(
            "{} deletion call(s), all inside one guarded {DELETION_SITE} or {CGROUP_SITE}",
            sites.len()
        ))
    } else {
        Err(problems.join("; "))
    }
}

fn is_definition(code: &str, at: usize) -> bool {
    code[..at].trim_end().ends_with("fn")
}

/// The guard refuses every fence and lock name and only those, and no
/// valid record id maps a record path onto a lock name.
fn guard_behaviour() -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use webprobe_lease::never_unlinked;
    for path in [
        "/l/fence",
        "/l/grants/g.lock",
        "/l/grant-0-g.lock",
        "/l/ticket-5-t.lock",
    ] {
        if !never_unlinked(Path::new(path)) {
            return Err(format!("{path} is not guarded"));
        }
    }
    if !never_unlinked(Path::new(OsStr::from_bytes(b"/l/\xff"))) {
        return Err("a non-UTF-8 name is not guarded".to_string());
    }
    for path in [
        "/l/grants/g.json",
        "/l/grants/g.revoked",
        "/l/grant-0-g.json",
    ] {
        if never_unlinked(Path::new(path)) {
            return Err(format!("{path} is wrongly guarded"));
        }
    }
    cgroup_guard_behaviour()
}

/// The cgroup guard admits only `<ulid>.scope` directly under a
/// `webprobe.slice`: never the slice, a peer manager's cgroup, or a
/// ledger path.
fn cgroup_guard_behaviour() -> Result<(), String> {
    use webprobe_lease::not_a_grant_scope;
    let ulid = "01JC0000000000000000000000";
    let refused = [
        "/sys/fs/cgroup/u/webprobe.slice".to_string(),
        "/sys/fs/cgroup/u".to_string(),
        "/sys/fs/cgroup/u/webprobe.slice/notes.scope".to_string(),
        format!("/sys/fs/cgroup/u/app.slice/{ulid}.scope"),
        format!("/sys/fs/cgroup/u/webprobe.slice/{ulid}"),
        format!("/sys/fs/cgroup/u/webprobe.slice/{ulid}.scope/child"),
        "/l/fence".to_string(),
        "/l/grants/g.lock".to_string(),
    ];
    for path in &refused {
        if !not_a_grant_scope(Path::new(path)) {
            return Err(format!("{path} is not guarded"));
        }
    }
    let admitted = format!("/sys/fs/cgroup/u/webprobe.slice/{ulid}.scope");
    if not_a_grant_scope(Path::new(&admitted)) {
        return Err(format!("{admitted} is wrongly guarded"));
    }
    Ok(())
}

/// Everything reachable inside a fence. Returns a census line.
fn fence_io_only(sources: &[Source]) -> Result<String, String> {
    let all: BTreeMap<String, Vec<(usize, Func)>> = index(sources);
    let mut roots: Vec<(usize, (usize, usize), String)> = Vec::new();
    for (k, src) in sources.iter().enumerate() {
        for block in impl_blocks(src, "Fence") {
            for f in functions(src)
                .into_iter()
                .filter(|f| inside(block, f.body.0))
            {
                roots.push((k, f.body, format!("Fence::{}", f.name)));
            }
        }
        for method in FENCE_ENTRIES {
            for span in call_args(src, method) {
                roots.push((
                    k,
                    span,
                    format!("{}:{} .{method}(..)", src.name, src.line(span.0)),
                ));
            }
        }
    }
    let methods = roots.iter().filter(|r| r.2.starts_with("Fence::")).count();
    if methods == 0 {
        return Err("no Fence methods found: the scan is vacuous".to_string());
    }
    let mut seen: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut queue = roots.clone();
    let mut problems = Vec::new();
    let mut helpers = BTreeSet::new();
    while let Some((k, span, label)) = queue.pop() {
        if !seen.insert((k, span.0)) {
            continue;
        }
        let src = &sources[k];
        problems.extend(violations(src, span, &label));
        for name in called(&src.code, span.0, span.1) {
            // Never descend into the fence entry points themselves: a
            // fenced body calling them would be caught as re-entrance.
            if FENCE_ENTRIES.contains(&name.as_str()) {
                problems.push(format!("{label}: re-enters the fence via {name}"));
                continue;
            }
            for (fk, f) in all.get(&name).into_iter().flatten() {
                helpers.insert(f.name.clone());
                queue.push((*fk, f.body, format!("{label} -> {}", f.name)));
            }
        }
    }
    if problems.is_empty() {
        Ok(format!(
            "{methods} Fence method(s), {} fence closure(s), {} reachable helper(s): {}",
            roots.len() - methods,
            helpers.len(),
            helpers.into_iter().collect::<Vec<_>>().join(", ")
        ))
    } else {
        problems.sort();
        problems.dedup();
        Err(problems.join("; "))
    }
}

fn index(sources: &[Source]) -> BTreeMap<String, Vec<(usize, Func)>> {
    let mut all: BTreeMap<String, Vec<(usize, Func)>> = BTreeMap::new();
    for (k, src) in sources.iter().enumerate() {
        for f in functions(src) {
            all.entry(f.name.clone()).or_default().push((k, f));
        }
    }
    all
}

fn violations(src: &Source, span: (usize, usize), label: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (word, class) in FORBIDDEN {
        for at in words(&src.code, word, span.0, span.1) {
            out.push(format!(
                "{label}: {class} ({word}) at {}:{}",
                src.name,
                src.line(at)
            ));
        }
    }
    // A blocking flock inside the fence is a wait; a probe must be
    // non-blocking.
    for at in words(&src.code, "flock", span.0, span.1) {
        let end = src.code[at..span.1].find(';').map_or(span.1, |p| at + p);
        if !src.code[at..end].contains("LOCK_NB") {
            out.push(format!(
                "{label}: wait (blocking flock) at {}:{}",
                src.name,
                src.line(at)
            ));
        }
    }
    // A mutex or thread join can block on another thread.
    for pattern in [".lock()", ".join()"] {
        let mut from = span.0;
        while let Some(p) = src.code[from..span.1].find(pattern) {
            out.push(format!(
                "{label}: wait ({pattern}) at {}:{}",
                src.name,
                src.line(from + p)
            ));
            from += p + pattern.len();
        }
    }
    out
}

/// The fence entry point records its timing only after the fence is
/// released, so opting in never lengthens a hold.
fn stats_outside(sources: &[Source]) -> Result<(), String> {
    let Some((src, f)) = sources.iter().find_map(|src| {
        functions(src)
            .into_iter()
            .find(|f| f.name == "fence_within")
            .map(|f| (src, f))
    }) else {
        return Err("no fence_within found".to_string());
    };
    let body = &src.code[f.body.0..f.body.1];
    let at = |needle: &str| body.find(needle);
    match (
        at("body(&mut fence)"),
        at("drop(fence)"),
        at("record_stats("),
    ) {
        (Some(run), Some(drop), Some(stats)) if run < drop && drop < stats => Ok(()),
        found => Err(format!(
            "{}: the fenced body, the release and the stats write are out of order: {found:?}",
            src.name
        )),
    }
}

/// Every planted file must fail exactly the scan its header declares,
/// and every control file must pass both.
fn planted(report: &mut Report) {
    let dir = PathBuf::from(STRUCTURAL);
    let mut invalid = match load_dir(&dir.join("invalid"), PLANTED) {
        Ok(v) => v,
        Err(why) => {
            report.check("planted", Err(why));
            return;
        }
    };
    let valid = match load_dir(&dir.join("valid"), PLANTED) {
        Ok(v) => v,
        Err(why) => {
            report.check("planted", Err(why));
            return;
        }
    };
    if invalid.is_empty() || valid.is_empty() {
        report.check(
            "planted",
            Err("no planted or control files: the meta-fixtures are vacuous".to_string()),
        );
        return;
    }
    invalid.sort_by(|a, b| a.name.cmp(&b.name));
    for src in &invalid {
        let name = stem(&src.name);
        let declared = src
            .raw
            .lines()
            .find_map(|l| l.trim().strip_prefix("// expect-invalid:"))
            .map(|s| s.trim().to_string());
        let one = std::slice::from_ref(src);
        let result = match declared.as_deref() {
            Some("never-unlink") => expect_fail(never_unlink(one), fence_io_only(one)),
            Some("fence-io-only") => expect_fail(fence_io_only(one), never_unlink(one)),
            other => Err(format!("no or unknown expect-invalid header: {other:?}")),
        };
        report.check(&format!("planted-{name}"), result);
    }
    for src in &valid {
        let name = stem(&src.name);
        let one = std::slice::from_ref(src);
        let result = match (never_unlink(one), fence_io_only(one)) {
            (Ok(_), Ok(_)) => Ok(()),
            (a, b) => Err(format!("a control file failed: {a:?} {b:?}")),
        };
        report.check(&format!("control-{name}"), result);
    }
}

fn stem(name: &str) -> String {
    let file = Path::new(name)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    file.strip_suffix(PLANTED).unwrap_or(&file).to_string()
}

/// The declared scan must fail; the other scan must not fail for a
/// reason the file was not planted with (it may be vacuous, which is
/// its own failure, so only its non-vacuity failures count).
fn expect_fail(
    declared: Result<String, String>,
    other: Result<String, String>,
) -> Result<(), String> {
    match declared {
        Ok(census) => Err(format!("the planted violation was not detected ({census})")),
        Err(why) if why.contains("vacuous") => {
            Err(format!("the scan was vacuous, not a detection: {why}"))
        }
        Err(why) => {
            println!("  detected: {why}");
            match other {
                Err(o) if !o.contains("vacuous") && !o.contains("expected exactly one") => {
                    Err(format!("the other scan also fired: {o}"))
                }
                _ => Ok(()),
            }
        }
    }
}
