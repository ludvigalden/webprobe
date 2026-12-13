//! Structural contracts over the sources: never-unlink, file I/O only
//! inside the fence, the grant seam (one grant constructor, one
//! launch), and no namespace or mount in the product. Planted files
//! prove each scan fires.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::Report;
use crate::scan::{Func, Source, call_args, called, functions, impl_blocks, words};

/// The crate sources the contracts run over.
const LEASE_SOURCES: &str = "pkg/rs/lease/src";
/// Everything the webprobe binary links: no process starts here except
/// through the lease crate's launch. Release tooling is not the product.
const PRODUCT_SOURCES: &[&str] = &[
    "pkg/rs/driver/src",
    "pkg/rs/ext/src",
    "pkg/rs/lease/src",
    "pkg/rs/plan/src",
    "pkg/rs/report/src",
    "pkg/rs/webprobe-kdl/src",
    "tools/webprobe/src",
];
/// The report code table, the only place the unreachable code may be
/// named.
const CODE_TABLE: &str = "pkg/rs/report/src/code.rs";
/// The code a launch without a grant raises. Since the driver's launch
/// boundary, it is reachable — a grant that never attached a scope —
/// so it may be named only where it is defined, raised and mapped.
const NO_GRANT_CODE: &str = "launch-without-grant";
const NO_GRANT_VARIANT: &str = "LaunchWithoutGrant";
const NO_GRANT_SITES: &[&str] = &[
    CODE_TABLE,
    "pkg/rs/driver/src/error.rs",
    "pkg/rs/driver/src/launch.rs",
    // the engine (firefox/webkit) launch boundary: the driver's second
    // launch, raising the same scopeless-grant refusal before its
    // webprobe_lease::launch
    "pkg/rs/driver/src/engine/mod.rs",
    "tools/webprobe/src/launch.rs",
];

/// The token, its one constructor, the one request that calls it and
/// the one launch that consumes it.
const GRANT: &str = "Grant";
const GRANT_CTOR: &str = "new";
const REQUEST: &str = "request";
const LAUNCH: &str = "launch";
/// The lease's one start for a tool that runs before any grant exists:
/// the NSS provisioning helpers, and the served source's request to
/// relmap for a browser build. No product file names the process
/// `Command` outside the two.
const TOOL_LAUNCH: &str = "launch_tool";
/// Traits that would let a grant be copied or conjured.
const FORBIDDEN_TRAITS: &[&str] = &["Clone", "Copy", "Default"];
/// Ways to start a process or replace the process image.
const LAUNCHERS: &[&str] = &[
    "pre_exec",
    "fork",
    "vfork",
    "posix_spawn",
    "posix_spawnp",
    "execv",
    "execve",
    "execvp",
    "execvpe",
    "execl",
    "execlp",
    "fexecve",
    "clone3",
    "CLONE_INTO_CGROUP",
];

/// The trees the no-namespace contract covers: the binary and every
/// library crate. Nothing there may create or enter a namespace or
/// mount, except the one realization site named below.
const NAMESPACE_SOURCES: &[&str] = &["pkg/rs", "tools/webprobe"];
/// The single sanctioned namespace site: the one launch. Its namespace
/// spellings are counted in the census, never skipped silently, and
/// the same spellings in any other product file stay a violation.
const NAMESPACE_ALLOWED: &str = "pkg/rs/lease/src/spawn.rs";
/// The spellings that create or enter a namespace, or mount. Matched
/// on the raw text, comments and literals included: a command line
/// naming `unshare` is as much a namespace as the syscall.
const NAMESPACE_WORDS: &[&str] = &["unshare", "setns", "CLONE_NEWNS", "MS_BIND"];
const NAMESPACE_CALL: &str = "mount(";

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
    match load_product() {
        Ok(product) => {
            report.check(
                "grant-seam-scan",
                grant_seam(&sources, &product).map(|census| {
                    println!("  grant-seam: {census}");
                }),
            );
            report.check(
                "launch-without-grant-one-home",
                no_grant_unreachable(&product).map(|note| {
                    println!("  census note: {note}");
                }),
            );
        }
        Err(why) => report.check("grant-seam-sources", Err(why)),
    }
    report.check(
        "no-namespace-scan",
        namespace_sources()
            .and_then(|sources| no_namespace(&sources))
            .map(|census| {
                println!("  no-namespace: {census}");
            }),
    );
    report.check(
        "namespace-allowance",
        namespace_allowance().map(|census| {
            println!("  namespace-allowance: {census}");
        }),
    );
    report.check(
        "lease-code-census",
        lease_code_census().map(|census| {
            println!("  lease codes: {census}");
        }),
    );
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
            Some("grant-seam") => expect_fail(grant_seam(one, one), never_unlink(one))
                .and_then(|()| expect_fail_quiet(fence_io_only(one))),
            Some("no-namespace") => expect_fail(no_namespace(one), never_unlink(one))
                .and_then(|()| expect_fail_quiet(fence_io_only(one))),
            other => Err(format!("no or unknown expect-invalid header: {other:?}")),
        };
        report.check(&format!("planted-{name}"), result);
    }
    for src in &valid {
        let name = stem(&src.name);
        let one = std::slice::from_ref(src);
        let declared = src
            .raw
            .lines()
            .find_map(|l| l.trim().strip_prefix("// control:"))
            .map(|s| s.trim().to_string());
        let result = match declared.as_deref() {
            Some("grant-seam") => grant_seam(one, one)
                .map(drop)
                .map_err(|e| format!("a control file failed: {e}")),
            Some("no-namespace") => no_namespace(one)
                .map(drop)
                .map_err(|e| format!("a control file failed: {e}")),
            _ => match (never_unlink(one), fence_io_only(one)) {
                (Ok(_), Ok(_)) => Ok(()),
                (a, b) => Err(format!("a control file failed: {a:?} {b:?}")),
            },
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

/// A scan that must not fire for a reason the file was not planted
/// with; vacuity is expected of a file planted for another scan.
fn expect_fail_quiet(other: Result<String, String>) -> Result<(), String> {
    match other {
        Err(o) if !o.contains("vacuous") => Err(format!("another scan also fired: {o}")),
        _ => Ok(()),
    }
}

fn load_product() -> Result<Vec<Source>, String> {
    let mut all = Vec::new();
    for dir in PRODUCT_SOURCES {
        let found = load_dir(Path::new(dir), ".rs")?;
        if found.is_empty() {
            return Err(format!("no sources under {dir}"));
        }
        all.extend(found);
    }
    Ok(all)
}

/// The byte span from a function's `fn` keyword to the end of its body.
fn whole_fn(src: &Source, f: &Func) -> (usize, usize) {
    let head = src.code[..f.body.0].rfind("fn").unwrap_or(f.body.0);
    (head, f.body.1)
}

/// The visibility written before a function's `fn` keyword.
fn visibility(src: &Source, f: &Func) -> String {
    let head = whole_fn(src, f).0;
    let line_start = src.code[..head].rfind('\n').map_or(0, |p| p + 1);
    src.code[line_start..head].trim().to_string()
}

/// The grant-seam contract: a `Grant` that only the crate can make, in
/// one place reached from the one request, and every process launch in
/// the product inside the one `launch` that takes `&Grant`. Returns a
/// census line on success.
fn grant_seam(lease: &[Source], product: &[Source]) -> Result<String, String> {
    let mut problems = Vec::new();
    // The struct: fields private, no copying or defaulting derive.
    let mut structs = Vec::new();
    for src in lease {
        for at in words(&src.code, GRANT, 0, src.code.len()) {
            if src.code[..at].trim_end().ends_with("struct") {
                structs.push((src, at));
            }
        }
    }
    let [(gsrc, gat)] = structs.as_slice() else {
        if structs.is_empty() {
            return Err(format!("no struct {GRANT}: the scan is vacuous"));
        }
        return Err(format!(
            "expected one struct {GRANT}, found {}",
            structs.len()
        ));
    };
    let item_start = gsrc.code[..*gat].rfind(['}', ';']).map_or(0, |p| p + 1);
    let attrs = &gsrc.code[item_start..*gat];
    for t in FORBIDDEN_TRAITS {
        if !words(attrs, t, 0, attrs.len()).is_empty() {
            problems.push(format!(
                "{}:{}: {GRANT} derives {t}",
                gsrc.name,
                gsrc.line(*gat)
            ));
        }
    }
    if let Some(open) = gsrc.code[*gat..].find(['{', ';']).map(|p| gat + p) {
        if gsrc.code.as_bytes()[open] == b'{' {
            let end = crate::scan::matching(&gsrc.code, open).unwrap_or(open);
            if !words(&gsrc.code, "pub", open, end).is_empty() {
                problems.push(format!(
                    "{}:{}: {GRANT} has a visible field",
                    gsrc.name,
                    gsrc.line(open)
                ));
            }
        } else {
            problems.push(format!(
                "{}: {GRANT} is not a struct with fields",
                gsrc.name
            ));
        }
    }
    // No hand-written copying or defaulting impl.
    for src in lease {
        for at in words(&src.code, "impl", 0, src.code.len()) {
            let Some(open) = src.code[at..].find(['{', ';']).map(|p| at + p) else {
                continue;
            };
            let header = &src.code[at..open];
            let names_grant = !words(header, GRANT, 0, header.len()).is_empty();
            if !names_grant || words(header, "for", 0, header.len()).is_empty() {
                continue;
            }
            for t in FORBIDDEN_TRAITS {
                if !words(header, t, 0, header.len()).is_empty() {
                    problems.push(format!(
                        "{}:{}: {GRANT} implements {t}",
                        src.name,
                        src.line(at)
                    ));
                }
            }
        }
    }
    // Constructors: the only fn that builds `Self` is a crate-private
    // `new`, and nothing public returns a fresh grant.
    let mut builders = Vec::new();
    for src in lease {
        for block in impl_blocks(src, GRANT) {
            let header_start = src.code[..block.0].rfind("impl").unwrap_or(block.0);
            let header = &src.code[header_start..block.0];
            if !words(header, "for", 0, header.len()).is_empty() {
                continue;
            }
            for f in functions(src)
                .into_iter()
                .filter(|f| inside(block, f.body.0))
            {
                let vis = visibility(src, &f);
                let (head, _) = whole_fn(src, &f);
                let sig = &src.code[head..f.body.0];
                let returns = sig.split("->").nth(1).unwrap_or("");
                let builds = !words(&src.code, "Self", f.body.0, f.body.1)
                    .into_iter()
                    .filter(|&p| src.code[p + 4..].trim_start().starts_with('{'))
                    .collect::<Vec<_>>()
                    .is_empty();
                let yields_self = !words(returns, "Self", 0, returns.len()).is_empty()
                    || !words(returns, GRANT, 0, returns.len()).is_empty();
                let public = vis.split_whitespace().any(|w| w == "pub");
                if builds {
                    builders.push((src, f.clone(), public));
                }
                if public && (builds || yields_self) {
                    problems.push(format!(
                        "{}:{}: public {} yields a {GRANT}",
                        src.name,
                        src.line(f.body.0),
                        f.name
                    ));
                }
            }
        }
        // A struct literal anywhere else would conjure one; a variant
        // of the same name declared inside an enum is not one.
        let enums: Vec<(usize, usize)> = words(&src.code, "enum", 0, src.code.len())
            .into_iter()
            .filter_map(|at| {
                let open = src.code[at..].find('{').map(|p| at + p)?;
                crate::scan::matching(&src.code, open).map(|end| (open, end))
            })
            .collect();
        for at in words(&src.code, GRANT, 0, src.code.len()) {
            if enums.iter().any(|span| inside(*span, at)) {
                continue;
            }
            let rest = src.code[at + GRANT.len()..].trim_start();
            let before = src.code[..at].trim_end();
            if rest.starts_with('{') && !before.ends_with("struct") && !before.ends_with("::") {
                problems.push(format!("{}:{}: a {GRANT} literal", src.name, src.line(at)));
            }
        }
    }
    match builders.as_slice() {
        [(_, f, false)] if f.name == GRANT_CTOR => {}
        found => problems.push(format!(
            "expected one crate-private {GRANT}::{GRANT_CTOR} building it, found {:?}",
            found
                .iter()
                .map(|(_, f, p)| (f.name.clone(), *p))
                .collect::<Vec<_>>()
        )),
    }
    // One request entry point, and the one constructor call beside it.
    let requests: Vec<&Source> = lease
        .iter()
        .filter(|src| {
            functions(src)
                .iter()
                .any(|f| f.name == REQUEST && visibility(src, f).starts_with("pub"))
        })
        .collect();
    let ctor = format!("{GRANT}::{GRANT_CTOR}");
    let mut ctor_calls = Vec::new();
    for src in lease {
        let mut from = 0;
        while let Some(p) = src.code[from..].find(&ctor) {
            let at = from + p;
            let after = src.code[at + ctor.len()..].trim_start();
            if after.starts_with('(') {
                ctor_calls.push((src, at));
            }
            from = at + ctor.len();
        }
    }
    match (requests.as_slice(), ctor_calls.as_slice()) {
        ([req], [(src, _)]) if std::ptr::eq(*req, *src) => {}
        (r, c) => problems.push(format!(
            "expected one public {REQUEST} and one {ctor}( call in its file, found {} and {}",
            r.len(),
            c.iter()
                .map(|(s, at)| format!("{}:{}", s.name, s.line(*at)))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
    // The one launch: public, taking `&Grant`.
    let mut launches = Vec::new();
    for src in lease {
        for f in functions(src).into_iter().filter(|f| f.name == LAUNCH) {
            let (head, _) = whole_fn(src, &f);
            let sig = &src.code[head..f.body.0];
            let takes = sig.replace(char::is_whitespace, "").contains("&Grant");
            if !visibility(src, &f).starts_with("pub") || !takes {
                problems.push(format!(
                    "{}:{}: {LAUNCH} is not a public function taking &{GRANT}",
                    src.name,
                    src.line(f.body.0)
                ));
            }
            launches.push((src.name.clone(), whole_fn(src, &f)));
        }
    }
    if launches.len() != 1 {
        problems.push(format!(
            "expected exactly one {LAUNCH}, found {}",
            launches.len()
        ));
    }
    // The tool launch: at most one, public, and taking no `&Grant`,
    // since it is what a tool runs under before any grant exists. The
    // only other place a process may start.
    let mut tool_launches = Vec::new();
    for src in lease {
        for f in functions(src).into_iter().filter(|f| f.name == TOOL_LAUNCH) {
            let (head, _) = whole_fn(src, &f);
            let sig = &src.code[head..f.body.0];
            if !visibility(src, &f).starts_with("pub")
                || sig.replace(char::is_whitespace, "").contains("&Grant")
            {
                problems.push(format!(
                    "{}:{}: {TOOL_LAUNCH} is not a public function taking no &{GRANT}",
                    src.name,
                    src.line(f.body.0)
                ));
            }
            tool_launches.push((src.name.clone(), whole_fn(src, &f)));
        }
    }
    if tool_launches.len() > 1 {
        problems.push(format!(
            "expected at most one {TOOL_LAUNCH}, found {}",
            tool_launches.len()
        ));
    }
    let in_launch = |src: &Source, at: usize| {
        launches
            .iter()
            .chain(&tool_launches)
            .any(|(name, span)| *name == src.name && inside(*span, at))
    };
    // Every way to start a process sits inside the launch or the tool
    // launch.
    let mut sited = 0usize;
    let mut threads = 0usize;
    for src in product {
        let mut hits: Vec<(usize, String)> = Vec::new();
        for word in LAUNCHERS {
            hits.extend(
                words(&src.code, word, 0, src.code.len())
                    .into_iter()
                    .map(|at| (at, (*word).to_string())),
            );
        }
        let commands = process_commands(src);
        hits.extend(
            commands
                .iter()
                .map(|&at| (at, "process::Command".to_string())),
        );
        for at in words(&src.code, "spawn", 0, src.code.len()) {
            let Some(args) = src.code[at + 5..].trim_start().strip_prefix('(') else {
                continue;
            };
            // A thread takes a closure; a process spawn takes nothing.
            let args = args.trim_start();
            if args.starts_with("move") || args.starts_with('|') {
                threads += 1;
            } else {
                hits.push((at, "spawn".to_string()));
            }
        }
        for (at, word) in hits {
            if is_definition(&src.code, at) {
                continue;
            }
            if in_launch(src, at) {
                sited += 1;
            } else {
                problems.push(format!(
                    "{}:{}: {word} outside {LAUNCH} and {TOOL_LAUNCH}",
                    src.name,
                    src.line(at)
                ));
            }
        }
    }
    if sited == 0 && problems.is_empty() {
        problems.push(format!("{LAUNCH} starts nothing: the scan is vacuous"));
    }
    if problems.is_empty() {
        Ok(format!(
            "one {GRANT} (private, no {}), one crate-private {ctor} called beside the one {REQUEST}, \
             one {LAUNCH}(&{GRANT}) and {} {TOOL_LAUNCH} holding all {sited} launch primitive(s) in {} product file(s); \
             {threads} thread spawn(s) elsewhere",
            FORBIDDEN_TRAITS.join("/"),
            tool_launches.len(),
            product.len()
        ))
    } else {
        Err(problems.join("; "))
    }
}

/// Offsets where a source names `std::process::Command`: a path to it,
/// an import of it, or a `Command::new` in a file that imports it.
fn process_commands(src: &Source) -> Vec<usize> {
    let code = &src.code;
    let mut out = Vec::new();
    for at in words(code, "Command", 0, code.len()) {
        let before = code[..at].trim_end();
        if before.ends_with("process::") {
            out.push(at);
            continue;
        }
        // `use std::process::{.., Command, ..}`.
        let stmt_start = code[..at].rfind(';').map_or(0, |p| p + 1);
        let stmt = &code[stmt_start..at];
        if stmt.trim_start().starts_with("use") && stmt.contains("process::") {
            out.push(at);
        }
    }
    out
}

/// The grantless-launch code keeps its one home: named only where the
/// driver defines and raises it (a grant with no scope) and the binary
/// maps it, never anywhere else.
fn no_grant_unreachable(product: &[Source]) -> Result<String, String> {
    let defined = webprobe_report::Code::ALL
        .iter()
        .any(|c| c.spelling() == NO_GRANT_CODE);
    if !defined {
        return Err(format!("{NO_GRANT_CODE} is not in the code table"));
    }
    let mut problems = Vec::new();
    for src in product {
        if NO_GRANT_SITES
            .iter()
            .any(|site| Path::new(&src.name) == Path::new(site))
        {
            continue;
        }
        for needle in [NO_GRANT_CODE, NO_GRANT_VARIANT] {
            if let Some(p) = src.raw.find(needle) {
                problems.push(format!("{}:{}: names {needle}", src.name, src.line(p)));
            }
        }
    }
    if problems.is_empty() {
        Ok(format!(
            "{NO_GRANT_CODE} is defined, raised by the driver's two {LAUNCH} boundaries \
             when the {GRANT} has no scope, and mapped by the binary: named nowhere else"
        ))
    } else {
        Err(problems.join("; "))
    }
}

/// The lease crate's error spellings, the binary's uncoded list, and
/// the report code table.
const LEASE_ERRORS: &str = "pkg/rs/lease/src/lib.rs";
const UNCODED_LIST: &str = "tools/webprobe/src/lease.rs";

/// Every lease error spelling exits 4: it is an infra row of the report
/// code table, or it is on the binary's uncoded list, never both and
/// never neither. A drift in either direction fails.
fn lease_code_census() -> Result<String, String> {
    let read = |path: &str| fs::read_to_string(path).map_err(|e| format!("{path}: {e}"));
    let errors = read(LEASE_ERRORS)?;
    let table = read(CODE_TABLE)?;
    let uncoded_src = read(UNCODED_LIST)?;
    let body = |text: &str, open: &str, close: &str| -> Result<String, String> {
        let start = text
            .find(open)
            .ok_or_else(|| format!("{open:?} not found"))?;
        let rest = &text[start..];
        let end = rest
            .find(close)
            .ok_or_else(|| format!("{close:?} not found after {open:?}"))?;
        Ok(rest[..end].to_string())
    };
    let quoted = |text: &str| -> Vec<String> {
        text.split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_string)
            .collect()
    };
    let lease: BTreeSet<String> = quoted(&body(
        &errors,
        "pub fn code(&self) -> &'static str {",
        "\n    }\n",
    )?)
    .into_iter()
    .collect();
    let uncoded_list = quoted(&body(&uncoded_src, "pub(crate) const UNCODED", "];")?);
    let uncoded: BTreeSet<String> = uncoded_list.iter().cloned().collect();
    let mut infra = BTreeSet::new();
    let mut other = BTreeSet::new();
    for line in table.lines() {
        let Some((_, rest)) = line.split_once("=> \"") else {
            continue;
        };
        let Some((spelling, class)) = rest.split_once("\",") else {
            continue;
        };
        // The row reads `Variant => "spelling", Class, retry|final,`.
        if class.split(',').next().map(str::trim) == Some("Infra") {
            infra.insert(spelling.to_string());
        } else {
            other.insert(spelling.to_string());
        }
    }
    if lease.len() < 20 || infra.is_empty() || uncoded.is_empty() {
        return Err(format!(
            "the census is vacuous: {} lease, {} infra, {} uncoded",
            lease.len(),
            infra.len(),
            uncoded.len()
        ));
    }
    let mut problems = Vec::new();
    if uncoded.len() != uncoded_list.len() {
        problems.push("the uncoded list names a code twice".to_string());
    }
    for code in &lease {
        match (infra.contains(code), uncoded.contains(code)) {
            (true, true) => problems.push(format!("{code} is both coded and uncoded")),
            (false, false) => problems.push(format!(
                "{code} is neither an infra code nor on the uncoded list"
            )),
            _ => {}
        }
        if other.contains(code) {
            problems.push(format!("{code} is a report code outside infra"));
        }
    }
    for code in &uncoded {
        if !lease.contains(code) {
            problems.push(format!("{code} is on the uncoded list but no lease error"));
        }
    }
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    let coded = lease.iter().filter(|c| infra.contains(*c)).count();
    Ok(format!(
        "{} lease spelling(s): {coded} infra-coded, {} uncoded (exit 4)",
        lease.len(),
        uncoded.len()
    ))
}

/// The one sanctioned namespace site is load-bearing: it exists, sits
/// inside the scanned trees, and holds the namespace spellings the
/// census counted. An emptied or renamed allowance fails here instead
/// of passing silently.
fn namespace_allowance() -> Result<String, String> {
    let path = Path::new(NAMESPACE_ALLOWED);
    let source = load(path).map_err(|why| format!("the allowance drifted: {why}"))?;
    let mut counted = 0usize;
    for word in NAMESPACE_WORDS {
        counted += words(&source.raw, word, 0, source.raw.len()).len();
    }
    let called = NAMESPACE_CALL.trim_end_matches('(');
    counted += words(&source.raw, called, 0, source.raw.len())
        .into_iter()
        .filter(|at| source.raw[at + called.len()..].starts_with('('))
        .count();
    if counted == 0 {
        return Err(format!(
            "{NAMESPACE_ALLOWED} holds no namespace spelling: the allowance covers nothing"
        ));
    }
    Ok(format!(
        "{NAMESPACE_ALLOWED} carries {counted} namespace spelling(s), counted in the scan"
    ))
}

/// Every Rust source under the no-namespace trees; an empty tree is a
/// vacuous scan, never a pass.
fn namespace_sources() -> Result<Vec<Source>, String> {
    let mut all = Vec::new();
    for dir in NAMESPACE_SOURCES {
        let found = load_dir(Path::new(dir), ".rs")?;
        if found.is_empty() {
            return Err(format!("no sources under {dir}: the scan would be vacuous"));
        }
        all.extend(found);
    }
    Ok(all)
}

/// No source outside the one realization site names a namespace or
/// mount primitive. The site's own spellings are counted, so an
/// emptied allowance is visible in the census, never silent. Returns a
/// census line on success.
fn no_namespace(sources: &[Source]) -> Result<String, String> {
    if sources.is_empty() {
        return Err("no sources: the scan is vacuous".to_string());
    }
    let mut problems = Vec::new();
    let mut allowed = 0usize;
    let mut covered = false;
    for src in sources {
        if src.name == NAMESPACE_ALLOWED {
            covered = true;
            for word in NAMESPACE_WORDS {
                allowed += words(&src.raw, word, 0, src.raw.len()).len();
            }
            let called = NAMESPACE_CALL.trim_end_matches('(');
            allowed += words(&src.raw, called, 0, src.raw.len())
                .into_iter()
                .filter(|at| src.raw[at + called.len()..].starts_with('('))
                .count();
            continue;
        }
        for word in NAMESPACE_WORDS {
            for at in words(&src.raw, word, 0, src.raw.len()) {
                problems.push(format!("{}:{}: {word}", src.name, src.line(at)));
            }
        }
        let called = NAMESPACE_CALL.trim_end_matches('(');
        for at in words(&src.raw, called, 0, src.raw.len()) {
            if src.raw[at + called.len()..].starts_with('(') {
                problems.push(format!("{}:{}: {NAMESPACE_CALL}", src.name, src.line(at)));
            }
        }
    }
    if problems.is_empty() {
        let _ = covered;
        Ok(format!(
            "{} files, no namespace or mount outside the one realization site \
             ({NAMESPACE_ALLOWED}: {allowed} spelling(s))",
            sources.len()
        ))
    } else {
        Err(problems.join("; "))
    }
}
