//! Structural contracts over the sources: never-unlink, file I/O only
//! inside the fence, the grant seam (one grant constructor, one launch
//! under a grant and one tool launch before any, every process start
//! inside them), and no namespace or mount in the product. Planted
//! files prove each scan fires.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::Report;
use crate::scan::{Func, Source, call_args, called, functions, impl_blocks, words};

/// The lease crate, a member of the workspace, and its sources, which
/// the contracts run over.
const LEASE_CRATE: &str = "pkg/rs/lease";
const LEASE_SOURCES: &str = "pkg/rs/lease/src";
/// The workspace manifest. Its member list is what the grant-seam scan
/// reads: every crate in the workspace, so no list kept by hand can
/// leave one out.
const WORKSPACE: &str = "Cargo.toml";
/// The crate whose binary is the product. The binary and every
/// workspace crate its normal dependencies reach are linked into it: a
/// process start in one of those, outside the two launches, is a
/// violation. The other members — the fixture harnesses and the
/// maintenance tool — and every build script are scanned as well, and
/// the starts in them are counted in the census. Release tooling is
/// not the product.
const BINARY: &str = "tools/webprobe";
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
/// relmap for a browser build. It names no grant at all — not `&`, not
/// `&mut`, not by value, not behind a pointer — and is called only from
/// the pinned callers below, each once, with the program alone.
const TOOL_LAUNCH: &str = "launch_tool";
/// The files that may call [`TOOL_LAUNCH`], each exactly once. A call
/// anywhere else, in any crate, is a start the contract did not admit.
const TOOL_LAUNCH_CALLERS: &[&str] = &[
    "tools/webprobe/src/browsers/realize.rs",
    "tools/webprobe/src/browsers/served.rs",
];
/// The third start, a tool run to its end within a bound, and the one
/// file that may call it: the `op` read of the solving step's key.
const BOUNDED_LAUNCH: &str = "launch_bounded";
const BOUNDED_CALLER: &str = "tools/webprobe/src/solver.rs";
/// Traits that would let a grant be copied or conjured.
const FORBIDDEN_TRAITS: &[&str] = &["Clone", "Copy", "Default"];
/// Ways to start a process or replace the process image, each matched
/// as a whole word in the code, comments and literals excepted,
/// whatever path reaches it: `libc::fork` and a glob-imported `execve`
/// are one word. Each is a function of the libc crate in the lock for
/// Linux, or its one flag, `CLONE_INTO_CGROUP`. With [`LIBC_CALLS`],
/// refused outside the two launches in every crate of the workspace: no
/// harness needs one.
const LAUNCHERS: &[&str] = &[
    "pre_exec",
    "fork",
    "vfork",
    "posix_spawn",
    "posix_spawnp",
    "execv",
    "execve",
    "execveat",
    "execvp",
    "execvpe",
    "execl",
    "execlp",
    "execle",
    "fexecve",
    "forkpty",
    "CLONE_INTO_CGROUP",
];
/// The libc starts whose names are ordinary words in a program — a
/// resolver has a `system` of its own. `system` and `syscall` are
/// functions of the libc crate in the lock; `popen` and `wordexp` it
/// does not bind for Linux, but a file may declare them itself; `Popen`
/// is the `subprocess` crate's constructor, refused like `popen`. Each
/// is read wherever it is called, and [`libc_starts`] tells the crate's
/// own from a start by what the name resolves to.
const LIBC_CALLS: &[&str] = &["system", "popen", "Popen", "syscall", "wordexp"];
/// The starts that go through the standard library's `Command`: the
/// type or its `CommandExt` named in a file, or a `.spawn(..)` that
/// takes no closure. In a crate the binary does not link these are
/// counted, since a harness starts the binary and host tools that way.
fn through_command(word: &str) -> bool {
    word == "spawn" || word.starts_with("process::")
}

/// The path heads that stay inside the crate.
const RELATIVE: &[&str] = &["crate", "self", "super"];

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
    match Workspace::read() {
        Ok(found) => {
            let scanned = found.scanned();
            report.check(
                "grant-seam-scan",
                grant_seam(&sources, &scanned, &found.crates, TOOL_LAUNCH_CALLERS).map(|census| {
                    println!("  grant-seam: {census}");
                }),
            );
            let linked: Vec<&Source> = scanned
                .iter()
                .filter(|file| file.linked)
                .map(|file| file.source)
                .collect();
            report.check(
                "launch-without-grant-one-home",
                no_grant_unreachable(&linked).map(|note| {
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
        let result = match declared.as_deref() {
            Some("never-unlink") => expect_fail(never_unlink(one(src)), fence_io_only(one(src))),
            Some("fence-io-only") => expect_fail(fence_io_only(one(src)), never_unlink(one(src))),
            Some("grant-seam") => expect_fail(seam(src, &[]), never_unlink(one(src)))
                .and_then(|()| expect_fail_quiet(fence_io_only(one(src)))),
            Some("no-namespace") => expect_fail(no_namespace(one(src)), never_unlink(one(src)))
                .and_then(|()| expect_fail_quiet(fence_io_only(one(src)))),
            other => Err(format!("no or unknown expect-invalid header: {other:?}")),
        };
        report.check(&format!("planted-{name}"), result);
    }
    for src in &valid {
        let name = stem(&src.name);
        let declared = src
            .raw
            .lines()
            .find_map(|l| l.trim().strip_prefix("// control:"))
            .map(|s| s.trim().to_string());
        let result = match declared.as_deref() {
            Some("grant-seam") => seam(src, &[])
                .map(drop)
                .map_err(|e| format!("a control file failed: {e}")),
            Some("no-namespace") => no_namespace(one(src))
                .map(drop)
                .map_err(|e| format!("a control file failed: {e}")),
            _ => match (never_unlink(one(src)), fence_io_only(one(src))) {
                (Ok(_), Ok(_)) => Ok(()),
                (a, b) => Err(format!("a control file failed: {a:?} {b:?}")),
            },
        };
        report.check(&format!("control-{name}"), result);
    }
}

/// One source as the single file of a single crate, both the lease and
/// what the binary links, with `pinned` callers of the tool launch: a
/// planted file names no pinned caller, so any call of it is refused.
fn seam(src: &Source, pinned: &[&str]) -> Result<String, String> {
    let file = Scanned {
        source: src,
        linked: true,
        krate: 0,
    };
    let crates = [Krate::of(one(src))];
    grant_seam(one(src), &[file], &crates, pinned)
}

/// One source, as the functions that take a slice want it.
fn one(src: &Source) -> &[Source] {
    std::slice::from_ref(src)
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

/// One scanned source and how the binary stands to its crate.
struct Scanned<'a> {
    source: &'a Source,
    /// The binary links the file: its crate is the binary or one its
    /// normal dependencies reach, and the file is under the crate's
    /// `src/`. A build script is under neither.
    linked: bool,
    /// The file's crate in the crate table.
    krate: usize,
}

/// What one crate defines, read over all of its sources: so a `Command`
/// that is the crate's own is told from the process `Command`, and a
/// module it re-exports is followed to what it is.
#[derive(Default)]
struct Krate {
    /// The names of the types it defines.
    types: BTreeSet<String>,
    /// Each name a file of the crate binds to the `process` module —
    /// `pub use std::process as proc` — with the path it denotes, itself
    /// followed through the others; each name publicly re-exported to a
    /// path to the type; and each name bound to the crate's own root,
    /// `extern crate self as me`. The table is the crate's, not the
    /// module's: a name re-exported in one module is read as re-exported
    /// in all.
    aliases: BTreeMap<String, Vec<String>>,
    /// The names of the free functions it declares, outside every `impl`.
    free_fns: BTreeSet<String>,
    /// For each method it declares inside an `impl`, the head of the
    /// type the `impl` is written for.
    methods: BTreeMap<String, BTreeSet<String>>,
    /// Each type alias it declares, with the path of what it names.
    type_aliases: BTreeMap<String, Vec<String>>,
    /// For each field of a type it declares, the field's type as written.
    fields: BTreeMap<(String, String), String>,
}

/// The workspace as the scan reads it: every source of every member,
/// each with whether the binary links it, and the crate table.
struct Workspace {
    /// Every source, in member order.
    files: Vec<Source>,
    /// For each file, whether the binary links it.
    linked: Vec<bool>,
    /// For each file, its crate in `crates`.
    owner: Vec<usize>,
    /// One entry per member, in member order.
    crates: Vec<Krate>,
}

impl Workspace {
    /// Every file as the scan takes it.
    fn scanned(&self) -> Vec<Scanned<'_>> {
        self.files
            .iter()
            .zip(&self.linked)
            .zip(&self.owner)
            .map(|((source, linked), krate)| Scanned {
                source,
                linked: *linked,
                krate: *krate,
            })
            .collect()
    }

    /// Fails closed on a manifest the scan cannot read: a workspace read
    /// wrong is no scan.
    fn read() -> Result<Self, String> {
        let members = members()?;
        let linked = linked_crates(&members)?;
        let mut workspace = Self {
            files: Vec::new(),
            linked: Vec::new(),
            owner: Vec::new(),
            crates: Vec::new(),
        };
        for (index, member) in members.iter().enumerate() {
            let found = load_dir(member, ".rs")?;
            if found.is_empty() {
                return Err(format!(
                    "no sources under {}: the scan would be vacuous",
                    member.display()
                ));
            }
            workspace.crates.push(Krate::of(&found));
            let src = member.join("src");
            let is_linked = linked.contains(member);
            for source in found {
                let in_src = Path::new(&source.name).starts_with(&src);
                workspace.linked.push(is_linked && in_src);
                workspace.owner.push(index);
                workspace.files.push(source);
            }
        }
        Ok(workspace)
    }
}

/// The workspace members the root manifest lists, as repository-relative
/// directories. A member pattern is refused: the scan reads crates,
/// and would have to guess what a pattern names.
fn members() -> Result<Vec<PathBuf>, String> {
    let text = fs::read_to_string(WORKSPACE).map_err(|e| format!("{WORKSPACE}: {e}"))?;
    let start = text
        .lines()
        .position(|line| line.trim_start().starts_with("members"))
        .ok_or_else(|| format!("{WORKSPACE}: no members list"))?;
    let mut list = Vec::new();
    for line in text.lines().skip(start) {
        let line = line.split('#').next().unwrap_or_default();
        for quoted in line.split('"').skip(1).step_by(2) {
            if quoted.contains('*') {
                return Err(format!("{WORKSPACE}: a member pattern, {quoted:?}"));
            }
            list.push(PathBuf::from(quoted));
        }
        if line.contains(']') {
            break;
        }
    }
    list.sort();
    list.dedup();
    if list.is_empty() {
        return Err(format!("{WORKSPACE}: an empty members list"));
    }
    for needed in [BINARY, LEASE_CRATE] {
        if !list.iter().any(|m| m == Path::new(needed)) {
            return Err(format!("{WORKSPACE}: {needed} is not a member"));
        }
    }
    Ok(list)
}

/// The members the binary links: itself and every member its normal
/// dependencies reach, by path, transitively. A dev or build dependency
/// is not linked, so it is not followed.
fn linked_crates(members: &[PathBuf]) -> Result<BTreeSet<PathBuf>, String> {
    let mut linked = BTreeSet::new();
    let mut queue = vec![PathBuf::from(BINARY)];
    while let Some(dir) = queue.pop() {
        if !linked.insert(dir.clone()) {
            continue;
        }
        for path in path_dependencies(&dir)? {
            if !members.contains(&path) {
                return Err(format!(
                    "{}: a dependency on {path:?}, which the workspace does not list",
                    dir.display()
                ));
            }
            queue.push(path);
        }
    }
    if !linked.contains(Path::new(LEASE_CRATE)) {
        return Err(format!(
            "the binary does not link {LEASE_CRATE}: the dependency read is wrong"
        ));
    }
    Ok(linked)
}

/// The workspace members a crate's normal dependencies name by path,
/// resolved against the repository root.
fn path_dependencies(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let manifest = dir.join("Cargo.toml");
    let text = fs::read_to_string(&manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let mut out = Vec::new();
    let mut normal = false;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.starts_with('[') {
            let table = line.trim_matches(['[', ']']);
            normal = table == "dependencies"
                || table.starts_with("dependencies.")
                || table.ends_with(".dependencies")
                || table.contains(".dependencies.");
            continue;
        }
        if !normal {
            continue;
        }
        if let Some((_, value)) = line.split_once("path") {
            let value = value.trim_start_matches([' ', '=']).trim_start();
            if let Some(value) = value.strip_prefix('"').and_then(|v| v.split('"').next()) {
                out.push(normalize(&dir.join(value)));
            }
        }
    }
    Ok(out)
}

/// A path with its `.` and `..` components resolved, as the members
/// are written.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

impl Krate {
    /// The crate's own type names, and the names bound to the process
    /// module or to a path to the type, read over its sources until
    /// following them adds nothing.
    fn of(sources: &[Source]) -> Self {
        let mut krate = Self::default();
        for src in sources {
            type_names(&src.code, &mut krate.types);
            let impls = impl_heads(&src.code);
            for f in crate::scan::functions(src) {
                let name = f.name.clone();
                let owner = impls
                    .iter()
                    .find(|(from, to, _)| inside((*from, *to), f.body.0))
                    .map(|(_, _, head)| head.clone());
                let Some(owner) = owner else {
                    krate.free_fns.insert(name);
                    continue;
                };
                krate.methods.entry(name).or_default().insert(owner);
            }
            for at in words(&src.code, "type", 0, src.code.len()) {
                let name = ident_at(&src.code, at + 4);
                if name.is_empty() {
                    continue;
                }
                let rest = &src.code[at + 4 + name.len()..];
                if let Some((_, target)) = rest.trim_start().split_once('=') {
                    let target = target.split(';').next().unwrap_or("").trim();
                    krate.type_aliases.insert(name.to_string(), path_of(target));
                }
            }
            field_types(&src.code, &mut krate.fields);
        }
        let uses: Vec<Uses> = sources.iter().map(Uses::of).collect();
        for _ in 0..4 {
            let mut grew = false;
            for file in &uses {
                for (index, (name, path, _)) in file.leaves.iter().enumerate() {
                    if name == "_" {
                        continue;
                    }
                    // A type reached through a name is followed where the
                    // name is a re-export another module can reach.
                    let reexport = file.public.contains(&index);
                    let (resolved, _, _) = file.resolve(path, &krate);
                    // The crate's own root, `extern crate self as me`.
                    let root = resolved.len() == 1 && RELATIVE.contains(&resolved[0].as_str());
                    let module =
                        resolved.len() > 1 && resolved.last().is_some_and(|last| last == "process");
                    let target = if root {
                        vec!["crate".to_string()]
                    } else {
                        resolved.clone()
                    };
                    if (root || module || reexport && through_process(&resolved))
                        && krate.aliases.get(name) != Some(&target)
                    {
                        krate.aliases.insert(name.clone(), target);
                        grew = true;
                    }
                }
            }
            if !grew {
                break;
            }
        }
        krate
    }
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

/// Whether a function is written `pub`, which another crate can reach:
/// `pub(crate)` and `pub(super)` stay inside.
fn is_public(src: &Source, f: &Func) -> bool {
    visibility(src, f)
        .split_whitespace()
        .any(|word| word == "pub")
}

/// The grant-seam contract: a `Grant` that only the crate can make, in
/// one place reached from the one request; one process launch in the
/// product inside the one `launch` that takes `&Grant`, and one tool
/// launch that names no grant and is called only where pinned. A start
/// is read by what it does in every crate of the workspace. Returns a
/// census line on success.
fn grant_seam(
    lease: &[Source],
    scanned: &[Scanned<'_>],
    crates: &[Krate],
    pinned: &[&str],
) -> Result<String, String> {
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
                .any(|f| f.name == REQUEST && is_public(src, f))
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
            if !is_public(src, &f) || !takes {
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
    // The tool launch: at most one, public, and naming no `Grant` at all
    // — not `&`, not `&mut`, not by value, not behind a pointer, in its
    // signature or its body. It is what a tool runs under before any
    // grant exists, so a grant in any form would make it a second
    // launch. The only other place a process may start.
    let mut tool_launches = Vec::new();
    for src in lease {
        for f in functions(src).into_iter().filter(|f| f.name == TOOL_LAUNCH) {
            let whole = whole_fn(src, &f);
            if !is_public(src, &f) || !words(&src.code, GRANT, whole.0, whole.1).is_empty() {
                problems.push(format!(
                    "{}:{}: {TOOL_LAUNCH} is not a public function that names no {GRANT}",
                    src.name,
                    src.line(whole.0)
                ));
            }
            tool_launches.push((src.name.clone(), whole));
        }
    }
    if tool_launches.len() > 1 {
        problems.push(format!(
            "expected at most one {TOOL_LAUNCH}, found {}",
            tool_launches.len()
        ));
    }
    // The tool launch's callers: the lease crate alone re-exports it,
    // under its own name only, and only the pinned files call it, each
    // once, with the program alone. Any other file that names it is a
    // start nobody admitted.
    let mut pinned_calls: BTreeMap<&str, usize> = pinned.iter().map(|file| (*file, 0)).collect();
    for file in scanned {
        let src = file.source;
        let in_lease = lease.iter().any(|l| l.name == src.name);
        for at in words(&src.code, TOOL_LAUNCH, 0, src.code.len()) {
            if is_definition(&src.code, at) {
                continue;
            }
            if in_use(&src.code, at) {
                if !in_lease {
                    problems.push(format!(
                        "{}:{}: {TOOL_LAUNCH} is imported outside the lease crate",
                        src.name,
                        src.line(at)
                    ));
                } else if let Some(name) = use_binds_as(&src.code, at, TOOL_LAUNCH) {
                    problems.push(format!(
                        "{}:{}: {TOOL_LAUNCH} is exported under another name, {name}, \
                         inside the lease crate",
                        src.name,
                        src.line(at)
                    ));
                }
                continue;
            }
            let Some(count) = pinned_calls.get_mut(src.name.as_str()) else {
                problems.push(format!(
                    "{}:{}: {TOOL_LAUNCH} is called outside its pinned callers ({})",
                    src.name,
                    src.line(at),
                    pinned.join(", ")
                ));
                continue;
            };
            *count += 1;
            let args = call_arguments(&src.code, at + TOOL_LAUNCH.len());
            match args.as_deref() {
                Some([argument]) if words(argument, GRANT, 0, argument.len()).is_empty() => {}
                found => problems.push(format!(
                    "{}:{}: {TOOL_LAUNCH} is called with {}, not the program alone",
                    src.name,
                    src.line(at),
                    match found {
                        None => "no argument list".to_string(),
                        Some(found) => format!("{} argument(s)", found.len()),
                    }
                )),
            }
        }
    }
    for (file, count) in &pinned_calls {
        if *count != 1 {
            problems.push(format!(
                "expected exactly one {TOOL_LAUNCH} call in {file}, found {count}"
            ));
        }
    }
    // The bounded tool run: at most one, public, naming no `Grant`, and
    // named outside the lease crate by its one caller alone.
    let mut bounded = Vec::new();
    for src in lease {
        for f in functions(src)
            .into_iter()
            .filter(|f| f.name == BOUNDED_LAUNCH)
        {
            let whole = whole_fn(src, &f);
            if !is_public(src, &f) || !words(&src.code, GRANT, whole.0, whole.1).is_empty() {
                problems.push(format!(
                    "{}:{}: {BOUNDED_LAUNCH} is not a public function that names no {GRANT}",
                    src.name,
                    src.line(whole.0)
                ));
            }
            bounded.push((src.name.clone(), whole));
        }
    }
    if bounded.len() > 1 {
        problems.push(format!(
            "expected at most one {BOUNDED_LAUNCH}, found {}",
            bounded.len()
        ));
    }
    // Its name is held as the tool launch's is: re-exported by the lease
    // crate alone and under no other name, never imported or called
    // anywhere else, the lease crate included, and called once by its one
    // caller, for the program that reads the key.
    for file in scanned {
        let src = file.source;
        let in_lease = lease.iter().any(|l| l.name == src.name);
        let mut calls = 0usize;
        for at in words(&src.code, BOUNDED_LAUNCH, 0, src.code.len()) {
            if is_definition(&src.code, at) {
                continue;
            }
            let why = if in_use(&src.code, at) {
                match (in_lease, use_binds_as(&src.code, at, BOUNDED_LAUNCH)) {
                    (true, None) => continue,
                    (true, Some(name)) => format!("is exported under another name, {name}"),
                    (false, _) => "is imported outside the lease crate".to_string(),
                }
            } else if src.name != BOUNDED_CALLER {
                format!("is named outside its one caller, {BOUNDED_CALLER}")
            } else {
                calls += 1;
                let args = call_arguments(&src.code, at + BOUNDED_LAUNCH.len());
                match args.as_deref().and_then(<[_]>::first) {
                    Some(program) if program.contains("OP_PROGRAM") => continue,
                    _ => "is not called for OP_PROGRAM".to_string(),
                }
            };
            problems.push(format!(
                "{}:{}: {BOUNDED_LAUNCH} {why}",
                src.name,
                src.line(at)
            ));
        }
        if src.name == BOUNDED_CALLER && calls != 1 {
            problems.push(format!(
                "expected exactly one {BOUNDED_LAUNCH} call in {BOUNDED_CALLER}, found {calls}"
            ));
        }
    }
    let in_launch = |src: &Source, at: usize| {
        launches
            .iter()
            .chain(&tool_launches)
            .chain(&bounded)
            .any(|(name, span)| *name == src.name && inside(*span, at))
    };
    // Every way to start a process sits inside the launch or the tool
    // launch, in every crate the binary links; a libc start or a raw
    // syscall is refused in every crate of the workspace.
    let mut sited = 0usize;
    let mut threads = 0usize;
    let mut linked_files = 0usize;
    let mut linked_crates = BTreeSet::new();
    let mut unlinked_starts = 0usize;
    let mut unlinked_files = 0usize;
    let mut unlinked_crates = BTreeSet::new();
    for file in scanned {
        let src = file.source;
        if file.linked {
            linked_files += 1;
            linked_crates.insert(file.krate);
        }
        let mut hits: Vec<(usize, String)> = Vec::new();
        for word in LAUNCHERS {
            hits.extend(
                words(&src.code, word, 0, src.code.len())
                    .into_iter()
                    .map(|at| (at, (*word).to_string())),
            );
        }
        hits.extend(
            process_commands(src, &crates[file.krate])
                .into_iter()
                .map(|(at, word)| (at, word.to_string())),
        );
        hits.extend(libc_starts(src, &crates[file.krate]));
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
        let mut counted = 0usize;
        for (at, word) in hits {
            if is_definition(&src.code, at) {
                continue;
            }
            if in_launch(src, at) {
                sited += 1;
            } else if !file.linked && through_command(&word) {
                counted += 1;
            } else {
                problems.push(format!(
                    "{}:{}: {word} outside {LAUNCH}, {TOOL_LAUNCH} and {BOUNDED_LAUNCH}",
                    src.name,
                    src.line(at)
                ));
            }
        }
        if counted > 0 {
            unlinked_starts += counted;
            unlinked_files += 1;
            unlinked_crates.insert(file.krate);
        }
    }
    if linked_files == 0 {
        problems.push("no file of a crate the binary links: the scan is vacuous".to_string());
    }
    if sited == 0 && problems.is_empty() {
        problems.push(format!("{LAUNCH} starts nothing: the scan is vacuous"));
    }
    if problems.is_empty() {
        Ok(format!(
            "one {GRANT} (private, no {}), one crate-private {ctor} called beside the one {REQUEST}, \
             one {LAUNCH}(&{GRANT}) and {} {TOOL_LAUNCH} naming no {GRANT}, each pinned caller calling it once ({}), {} {BOUNDED_LAUNCH} called by {BOUNDED_CALLER} alone; \
             holding all {sited} launch primitive(s) in {linked_files} file(s) of {} crate(s) the binary links; \
             {} crate(s) of the workspace scanned in {} file(s), {unlinked_starts} start(s) counted \
             in {unlinked_files} file(s) of {} crate(s) it does not link; {threads} thread spawn(s) elsewhere",
            FORBIDDEN_TRAITS.join("/"),
            tool_launches.len(),
            pinned.len(),
            bounded.len(),
            linked_crates.len(),
            crates.len(),
            scanned.len(),
            unlinked_crates.len()
        ))
    } else {
        Err(problems.join("; "))
    }
}

/// Whether a word at `at` sits in a `use` item: the item's head is all
/// that stands between it and the previous item.
fn in_use(code: &str, at: usize) -> bool {
    let start = code[..at].rfind([';', '}']).map_or(0, |p| p + 1);
    let mut head = code[start..at].trim_start();
    // `pub mod name { use ..`, a wrapper module: its brace opens the item.
    for _ in 0..4 {
        let rest = after_visibility(head);
        let Some(rest) = rest
            .strip_prefix("mod")
            .filter(|rest| rest.starts_with(char::is_whitespace))
        else {
            break;
        };
        let rest = rest.trim_start();
        let name = ident_at(rest, 0);
        let Some((_, inner)) = rest[name.len()..].trim_start().split_once('{') else {
            break;
        };
        if name.is_empty() {
            break;
        }
        head = inner.trim_start();
    }
    after_visibility(head).starts_with("use")
}

/// An item's text past `pub` and `pub(..)`.
fn after_visibility(text: &str) -> &str {
    let rest = text.strip_prefix("pub").map_or(text, str::trim_start);
    match rest.strip_prefix('(') {
        Some(after) => after.split_once(')').map_or(rest, |(_, after)| after),
        None => rest,
    }
    .trim_start()
}

/// The other name a `use` item at `at` binds `TOOL_LAUNCH` to, where
/// it renames it.
fn use_binds_as(code: &str, at: usize, launch: &str) -> Option<String> {
    let rest = at + launch.len();
    let keyword = rest + code[rest..].len() - code[rest..].trim_start().len();
    let name = ident_at(code, keyword + 2);
    (ident_at(code, rest) == "as" && !name.is_empty() && name != launch).then(|| name.to_string())
}

/// The arguments of the call whose callee ends at `from`, each at
/// depth zero; `None` where no argument list follows.
fn call_arguments(code: &str, from: usize) -> Option<Vec<&str>> {
    let rest = &code[from..];
    let open = from + rest.len() - rest.trim_start().len();
    if code.as_bytes().get(open) != Some(&b'(') {
        return None;
    }
    let close = crate::scan::matching(code, open)?;
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = open + 1;
    for (at, byte) in code
        .as_bytes()
        .iter()
        .enumerate()
        .take(close - 1)
        .skip(open + 1)
    {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                out.push(&code[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    let last = &code[start..close - 1];
    if !out.is_empty() || !last.trim().is_empty() {
        out.push(last);
    }
    Some(out)
}

/// Offsets where a source names the process `Command` or its
/// `CommandExt`, by what the name denotes and not by how it was
/// imported: each with its class.
///
/// A `use` item is read into what it binds, so a name bound plainly,
/// renamed, through a module's alias or nested in braces is followed to
/// its path, and a path that runs through `process` is the type however
/// it was spelled; an import of the module's whole content names it as
/// well. A name nothing binds is the type too, unless the file itself
/// declares it — a type, a variant or a field of that name — since a
/// glob import never shadows what the file declares. A name not reached
/// through `process` is the crate's own when its head is relative to
/// the crate, is bound to something else, or sits three or more
/// segments into another crate, which is a member of that crate's item.
/// A path of two segments into another crate is not guessed at:
/// `clap::Command` is refused like a re-export of the type. A head
/// relative to the crate has its next segment followed through what a
/// file of the crate re-exports it as, so `crate::proc::Command` is the
/// type where some file holds `pub use std::process as proc`.
///
/// Not seen: the type re-exported through another crate's module under
/// a path without `process`, and a start through a third-party crate
/// whose start type carries another name.
fn process_commands(src: &Source, krate: &Krate) -> Vec<(usize, &'static str)> {
    let code = &src.code;
    let uses = Uses::of(src);
    let mut out = Vec::new();
    for (_, path, at) in &uses.leaves {
        let (resolved, bound, via_module) = uses.resolve(path, krate);
        if names_process(&resolved, bound, krate) {
            if let Some(class) = class_of(&resolved) {
                out.push((*at, reached(class, via_module)));
            }
        }
    }
    for (path, at) in &uses.globs {
        if path.last().is_some_and(|last| last == "process") {
            out.push((*at, "process::Command"));
        }
    }
    for word in ["Command", "CommandExt"] {
        let class = if word == "Command" {
            "process::Command"
        } else {
            "process::CommandExt"
        };
        for at in words(code, word, 0, code.len()) {
            if uses.items.iter().any(|span| inside(*span, at)) {
                continue;
            }
            let before = code[..at].trim_end();
            let after = code[at + word.len()..].trim_start();
            if before.ends_with('.') || after.starts_with('!') {
                continue;
            }
            let (path, bound, via_module) = uses.resolve(&path_ending_at(code, at), krate);
            let declared =
                path.len() == 1 && (declares_name(code, at) || declares_type(code, word));
            if !declared && names_process(&path, bound, krate) {
                out.push((at, reached(class, via_module)));
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The class of a path that ends in the process `Command` or its
/// `CommandExt`.
fn class_of(path: &[String]) -> Option<&'static str> {
    match path.last()?.as_str() {
        "Command" => Some("process::Command"),
        "CommandExt" => Some("process::CommandExt"),
        _ => None,
    }
}

/// The class of a start, saying so where the type was reached through
/// a module a crate re-exported.
fn reached(class: &'static str, via_module: bool) -> &'static str {
    match (class, via_module) {
        ("process::Command", true) => "process::Command via a re-exported module",
        ("process::CommandExt", true) => "process::CommandExt via a re-exported module",
        _ => class,
    }
}

/// Whether a path runs through `process` to its last segment.
fn through_process(path: &[String]) -> bool {
    path.windows(2)
        .any(|pair| pair[0] == "process" && class_of(&pair[1..]).is_some())
}

/// Whether a path names the process `Command`: through `process`,
/// whatever it was bound as, a re-exported module included; unbound and
/// alone, unless the file declares it, which the caller has said; or
/// unbound and two segments into another crate, which is not guessed at.
/// Otherwise it is the crate's own: a relative or bound head, a type the
/// crate defines, or a member three or more segments into another crate.
fn names_process(path: &[String], bound: bool, krate: &Krate) -> bool {
    if class_of(path).is_none() {
        return false;
    }
    if through_process(path) {
        return true;
    }
    let Some(head) = path.first() else {
        return false;
    };
    if RELATIVE.contains(&head.as_str()) || bound || path.len() >= 3 {
        return false;
    }
    path.len() == 1 || !krate.types.contains(head)
}

/// Offsets where a source names a libc start — a word of [`LIBC_CALLS`],
/// or `clone` through `libc` — wherever the name is a start and by what
/// it resolves to, so the crate's own of the same name is no start:
///
/// - an import of one, whatever name it is bound to, and a call of the
///   name an import bound it to; an import of the crate's own free
///   function of that name is not one;
/// - a name qualified by a path, called or not, `libc::system` taken as
///   a value and `subprocess::Popen::new(..)` alike: refused unless the
///   head is a type the crate declares — a type alias followed to what it
///   names — or the `impl`'s own type behind `Self`, and the crate
///   declares that method for that type: `S::system(s)` passes where some
///   `impl S` or `impl Trait for S` of the crate declares `fn system`,
///   `Local::system("x")` on a type the crate declares no such method
///   for does not;
/// - a free call, unless the file, or an import of the file to a path
///   relative to the crate, names a free function the crate declares;
/// - a method call, unless the receiver's type is the crate's own and
///   the crate declares that method for that type: the receiver is read
///   from the `impl` the call sits in, a `let` in the call's own scope, a
///   parameter or a field, past `Box`, `Rc` and `Arc`; a receiver the
///   scan cannot read is not the crate's own.
///
/// `clone` is read only where its path runs through `libc`, qualified or
/// imported: everywhere else the word is the standard library's method.
fn libc_starts(src: &Source, krate: &Krate) -> Vec<(usize, String)> {
    let code = &src.code;
    let uses = Uses::of(src);
    let mut out = Vec::new();
    let in_use = |at: usize| uses.items.iter().any(|span| inside(*span, at));
    let is_start = |path: &[String]| {
        path.last().is_some_and(|last| {
            LIBC_CALLS.contains(&last.as_str())
                || last == "clone"
                    && path
                        .first()
                        .is_some_and(|head| head == "libc" && path.len() == 2)
        })
    };
    for (name, path, at) in &uses.leaves {
        let (resolved, _, _) = uses.resolve(path, krate);
        if !is_start(&resolved) {
            continue;
        }
        let last = resolved.last().cloned().unwrap_or_default();
        let crate_own = *name == last
            && resolved
                .first()
                .is_some_and(|head| RELATIVE.contains(&head.as_str()))
            && krate.free_fns.contains(&last);
        if !crate_own {
            out.push((*at, last.clone()));
        }
        if *name != last {
            for call in words(code, name, 0, code.len()) {
                let after = code[call + name.len()..].trim_start().starts_with('(');
                let method = code[..call].trim_end().ends_with('.');
                if !in_use(call) && after && !method {
                    out.push((call, last.clone()));
                }
            }
        }
    }
    for word in LIBC_CALLS.iter().copied().chain(["clone"]) {
        for at in words(code, word, 0, code.len()) {
            if in_use(at) || is_definition(code, at) {
                continue;
            }
            let before = code[..at].trim_end();
            let after = code[at + word.len()..].trim_start();
            // Read wherever the name is a start: called as a method, as a
            // free function, qualified — `<T as Trait>::name(..)`,
            // `Type::name(..)`, `subprocess::Popen::new(..)` — or taken as
            // a value, `libc::system` without a call. A bare word that is
            // none of these is a field's or a variable's name.
            let method =
                before.ends_with('.') && (after.starts_with('(') || after.starts_with("::<"));
            // A field of that name, `self.system.resolve(..)`, is no call.
            if before.ends_with('.') && !method {
                continue;
            }
            let angle = before
                .strip_suffix("::")
                .is_some_and(|rest| rest.ends_with('>'));
            let qualified = angle || before.ends_with("::");
            if !qualified && !after.starts_with('(') {
                continue;
            }
            let (path, _, _) = uses.resolve(&path_ending_at(code, at), krate);
            // The type the path names, the method's own segment dropped.
            let owner = path
                .get(..path.len().saturating_sub(1))
                .unwrap_or(&[])
                .to_vec();
            if method {
                if word == "clone" {
                    continue;
                }
                if !declares_method(src, krate, at, word, None) {
                    out.push((at, word.to_string()));
                }
            } else if qualified {
                if word == "clone" {
                    if is_start(&path) {
                        out.push((at, word.to_string()));
                    }
                } else {
                    let head = if angle {
                        qualified_head(code, at).unwrap_or_default()
                    } else {
                        owner
                    };
                    if !declares_method(src, krate, at, word, Some(&head)) {
                        out.push((at, word.to_string()));
                    }
                }
            } else if word != "clone" {
                let declared_here = crate::scan::functions(src)
                    .iter()
                    .any(|f| f.name == word && !inside_impl(code, f.body.0));
                let imported = uses.leaves.iter().any(|(name, path, _)| {
                    name == word
                        && path
                            .first()
                            .is_some_and(|head| RELATIVE.contains(&head.as_str()))
                });
                if !(krate.free_fns.contains(word) && (declared_here || imported)) {
                    out.push((at, word.to_string()));
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Whether the head of a resolved path is the crate's own: `Self`,
/// relative to the crate, or a type the crate declares.
/// The type a path names where that type is the crate's own: a type alias
/// is followed to what it names, `Self` is the `impl`'s, a path relative
/// to the crate is its last segment; `None` for anything else.
fn own_type(path: &[String], krate: &Krate) -> Option<String> {
    let head = path.first()?;
    let followed: Vec<String> = match krate.type_aliases.get(head) {
        Some(target) => target.iter().chain(&path[1..]).cloned().collect(),
        None => path.to_vec(),
    };
    let head = followed.first()?;
    if head == "Self" {
        return Some("Self".to_string());
    }
    if RELATIVE.contains(&head.as_str()) {
        return followed.last().cloned();
    }
    krate
        .types
        .contains(head)
        .then(|| followed.last().cloned())
        .flatten()
}

/// Whether the crate declares a method of `word` for the type a call
/// names: the receiver of a method call (`path` `None`), or the head of
/// an associated call. `Self` is the type of the `impl` the call sits in.
fn declares_method(
    src: &Source,
    krate: &Krate,
    at: usize,
    word: &str,
    path: Option<&[String]>,
) -> bool {
    let code = &src.code;
    let named = match path {
        Some(path) => own_type(path, krate),
        None => receiver_type(src, krate, at),
    };
    let named = match named.as_deref() {
        Some("Self") => {
            impl_self_type(code, at).and_then(|found| own_type(&path_of(&found), krate))
        }
        other => other.map(str::to_string),
    };
    named.is_some_and(|ty| {
        krate
            .methods
            .get(word)
            .is_some_and(|owners| owners.contains(&ty))
    })
}

/// The head of a call written `<T as Trait>::name(..)`: the path in the
/// brackets' first half.
fn qualified_head(code: &str, at: usize) -> Option<Vec<String>> {
    let inner = code[..at].trim_end();
    let brackets = inner.strip_suffix("::")?;
    let close = brackets.len() - 1;
    let bytes = code.as_bytes();
    if bytes.get(close) != Some(&b'>') {
        return None;
    }
    let mut depth = 0i32;
    let mut open = None;
    for k in (0..close).rev() {
        match bytes[k] {
            b'>' => depth += 1,
            b'<' => {
                // The bracket that opens this one, past any nested.
                if depth == 0 {
                    open = Some(k);
                    break;
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    let open = open?;
    let inside = &code[open + 1..close];
    let first = inside.split(" as ").next().unwrap_or(inside);
    Some(path_of(first))
}

/// Every `impl` block: its span, from `impl` to its close, and the head
/// of the type it is written for.
fn impl_heads(code: &str) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    for at in words(code, "impl", 0, code.len()) {
        let before = code[..at].trim_end();
        let item = before.is_empty() || before.ends_with([';', '}', '{', ']']);
        if !item {
            continue;
        }
        let Some(open) = code[at..].find('{').map(|p| at + p) else {
            continue;
        };
        if code[at..open].contains(';') {
            continue;
        }
        let Some(end) = crate::scan::matching(code, open) else {
            continue;
        };
        let head = path_of(&impl_header_type(&code[at + 4..open]))
            .last()
            .cloned()
            .unwrap_or_default();
        out.push((at, end, head));
    }
    out
}

/// The type an `impl` header is written for: past its generics and past
/// a trait's `for`.
fn impl_header_type(header: &str) -> String {
    let mut text = header.trim();
    let bytes = text.as_bytes();
    if bytes.first() == Some(&b'<') {
        let mut depth = 0i32;
        for (k, byte) in bytes.iter().enumerate() {
            match byte {
                b'<' => depth += 1,
                b'>' => {
                    depth -= 1;
                    if depth == 0 {
                        text = text[k + 1..].trim();
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    match top_level_for(text) {
        Some((_, after)) => after.trim().to_string(),
        None => text.to_string(),
    }
}

/// The spans of every `impl` block's body, from its `impl` to its close.
fn impl_spans(code: &str) -> Vec<(usize, usize)> {
    impl_heads(code)
        .into_iter()
        .map(|(from, to, _)| (from, to))
        .collect()
}

/// Whether an offset lies inside one of the source's `impl` blocks.
fn inside_impl(code: &str, at: usize) -> bool {
    impl_heads(code)
        .iter()
        .any(|(from, to, _)| inside((*from, *to), at))
}

/// Whether the receiver of the method call whose name is at `at` has a
/// type the crate declares or a path relative to the crate: the leading
/// name is read from the `impl` the call sits in (`self`), a `let`, a
/// parameter or a closure's, and each further name from the field of
/// that name in the type found. What cannot be read is not the crate's own.
fn receiver_type(src: &Source, krate: &Krate, at: usize) -> Option<String> {
    let code = &src.code;
    let dot = code[..at].trim_end().rfind('.')?;
    let (_, chain) = receiver_chain(code, dot)?;
    let mut names = chain.iter().rev();
    let first = names.next()?;
    let mut ty = if first == "self" {
        impl_self_type(code, dot)
    } else {
        binding_type(src, dot, first)
    };
    for field in names {
        let cur = ty.as_deref()?;
        ty = krate.fields.get(&(path_head(cur), field.clone())).cloned();
    }
    // `Box<S>`, `Rc<S>` and `Arc<S>` dereference to `S`.
    ty.as_deref()
        .map(smart_inner)
        .and_then(|found| own_type(&path_of(found), krate))
}

/// A smart pointer's text with its pointer taken off.
fn smart_inner(text: &str) -> &str {
    let text = text.trim();
    for pointer in ["Box<", "Rc<", "Arc<"] {
        if let Some(rest) = text.strip_prefix(pointer) {
            return rest.trim_end_matches('>').trim();
        }
    }
    text
}

/// The names of a receiver read back from its last dot — `self`, a
/// local, or a field chain — with the offset the receiver starts at;
/// `None` where it is an expression the scan does not read.
fn receiver_chain(code: &str, dot: usize) -> Option<(usize, Vec<String>)> {
    let bytes = code.as_bytes();
    let mut chain = Vec::new();
    let mut cursor = dot;
    loop {
        let mut j = cursor;
        while j > 0 && bytes[j - 1].is_ascii_whitespace() {
            j -= 1;
        }
        // Past a method's own turbofish.
        if j > 0 && bytes[j - 1] == b'>' {
            let mut depth = 0i32;
            while j > 0 {
                j -= 1;
                match bytes[j] {
                    b'>' => depth += 1,
                    b'<' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            while j > 0 && bytes[j - 1].is_ascii_whitespace() {
                j -= 1;
            }
        }
        let mut name = j;
        while name > 0 && (bytes[name - 1].is_ascii_alphanumeric() || bytes[name - 1] == b'_') {
            name -= 1;
        }
        if name == j {
            return None;
        }
        chain.push(code[name..j].to_string());
        let mut k = name;
        while k > 0 && bytes[k - 1].is_ascii_whitespace() {
            k -= 1;
        }
        if k > 0 && bytes[k - 1] == b'.' {
            cursor = k - 1;
            continue;
        }
        return Some((name, chain));
    }
}

/// The type the `impl` block around `at` is written for, as its text.
fn impl_self_type(code: &str, at: usize) -> Option<String> {
    let spans = impl_spans(code);
    let mut found = None;
    for (from, to) in &spans {
        if inside((*from, *to), at) && found.is_none_or(|(start, _)| *from > start) {
            found = Some((*from, *to));
        }
    }
    let (from, to) = found?;
    let header = &code[from + 4..to];
    let open = header.find('{')?;
    let mut text = header[..open].trim();
    if let Some((_, after)) = top_level_for(text) {
        text = after.trim();
    }
    let bytes = text.as_bytes();
    if bytes.first() == Some(&b'<') {
        let mut depth = 0i32;
        for (k, byte) in bytes.iter().enumerate() {
            match byte {
                b'<' => depth += 1,
                b'>' => {
                    depth -= 1;
                    if depth == 0 {
                        text = text[k + 1..].trim();
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    Some(text.to_string())
}

/// The header's text from its `for`, the trait's own part dropped.
fn top_level_for(text: &str) -> Option<(usize, &str)> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    for (k, byte) in bytes.iter().enumerate() {
        match byte {
            b'<' => depth += 1,
            b'>' => depth -= 1,
            b'f' if depth == 0 && text[k..].starts_with("for ") => {
                return Some((k, &text[k + 3..]));
            }
            _ => {}
        }
    }
    None
}

/// The type a local of `name` has where it is used at `at`, as its text:
/// from the nearest `let` of that name in the enclosing function, its
/// written type or, failing that, the type its initialiser builds; or
/// else from `name: Type` among the parameters and the body before `at`.
fn binding_type(src: &Source, at: usize, name: &str) -> Option<String> {
    let code = &src.code;
    let outer = crate::scan::functions(src)
        .into_iter()
        .filter(|f| inside(f.body, at))
        .max_by_key(|f| f.body.0)?;
    let head = code[..outer.body.0].rfind("fn")?;
    let region = &code[head..at];
    let mut found: Option<(usize, String)> = None;
    for at in words(region, "let", 0, region.len()) {
        // Only a `let` whose block is still open at the call.
        if !in_scope(code, head + at, head + region.len()) {
            continue;
        }
        let rest = region[at + 3..].trim_start();
        let rest = rest.strip_prefix("mut ").unwrap_or(rest);
        if !rest.starts_with(name) || !ident_at(rest, name.len()).is_empty() {
            continue;
        }
        let after = rest[name.len()..].trim_start();
        if let Some(ty) = after.strip_prefix(':') {
            let ty = ty.split(['=', ';']).next().unwrap_or("").trim();
            found = Some((at, ty.to_string()));
        } else if let Some(rest) = after.strip_prefix('=') {
            let init = rest.split(';').next().unwrap_or("").trim();
            found = Some((at, initialiser_type(init)));
        }
    }
    if let Some((_, ty)) = &found {
        if !ty.is_empty() {
            return Some(ty.clone());
        }
    }
    for at in words(region, name, 0, region.len()) {
        let after = region[at + name.len()..].trim_start();
        if after.starts_with(':')
            && region[..at]
                .trim_end()
                .ends_with(|c: char| c.is_whitespace() || "(),|".contains(c))
        {
            let ty = after[1..]
                .split([',', ')', '|', '='])
                .next()
                .unwrap_or("")
                .trim();
            if !ty.is_empty() {
                return Some(ty.to_string());
            }
        }
    }
    found.map(|(_, ty)| ty).filter(|ty| !ty.is_empty())
}

/// Whether the block a binding at `binding` sits in is still open at
/// `at`: the innermost brace that opens before the binding closes after.
fn in_scope(code: &str, binding: usize, at: usize) -> bool {
    let bytes = code.as_bytes();
    let mut depth = 0i32;
    let mut open = None;
    for k in (0..binding).rev() {
        match bytes[k] {
            b'}' => depth += 1,
            b'{' => {
                if depth == 0 {
                    open = Some(k);
                    break;
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    open.is_some_and(|open| crate::scan::matching(code, open).is_some_and(|close| close > at))
}

/// The type an initialiser builds, where it shows: `Type::new(..)`,
/// `Type::default()`, a path into another crate, or a struct literal.
fn initialiser_type(init: &str) -> String {
    let init = init
        .trim_start_matches(['&', ' '])
        .trim_start_matches("mut ")
        .trim_start();
    let path = path_of(init);
    if path.is_empty() {
        return String::new();
    }
    path.join("::")
}

/// The leading path of a type's text: its identifiers over `::`, past
/// references and lifetimes, up to its first generic.
fn path_of(text: &str) -> Vec<String> {
    let mut text = text.trim().trim_start_matches(['&', '*', ' ']);
    for _ in 0..4 {
        let rest = text.strip_prefix("mut ").unwrap_or(text);
        let rest = rest.trim_start();
        if rest.as_bytes().first() == Some(&39) {
            // A lifetime: `'a`, dropped.
            let lifetime = 1 + rest[1..]
                .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                .unwrap_or(0);
            text = rest[lifetime..].trim_start();
            continue;
        }
        text = rest;
        break;
    }
    let mut out = Vec::new();
    let mut k = 0;
    loop {
        let name = ident_at(text, k);
        if name.is_empty() {
            break;
        }
        out.push(name.to_string());
        k += name.len();
        let rest = text[k..].trim_start();
        let skipped = text[k..].len() - rest.len();
        if rest.starts_with("::") {
            k += skipped + 2;
            continue;
        }
        break;
    }
    out
}

/// The head of a type's text.
fn path_head(text: &str) -> String {
    path_of(text).first().cloned().unwrap_or_default()
}

/// The path a name at `at` ends, read back over `::` to its head.
fn path_ending_at(code: &str, at: usize) -> Vec<String> {
    let bytes = code.as_bytes();
    let mut path = vec![code[at..at + ident_at(code, at).len()].to_string()];
    let mut cursor = at;
    loop {
        let mut j = cursor;
        while j > 0 && bytes[j - 1].is_ascii_whitespace() {
            j -= 1;
        }
        if j < 2 || &code[j - 2..j] != "::" {
            break;
        }
        let start = j - 2;
        let mut head = start;
        while head > 0 && bytes[head - 1].is_ascii_whitespace() {
            head -= 1;
        }
        let name = head;
        while head > 0 && (bytes[head - 1].is_ascii_alphanumeric() || bytes[head - 1] == b'_') {
            head -= 1;
        }
        if head == name {
            break;
        }
        path.insert(0, code[head..name].to_string());
        cursor = head;
    }
    path
}

/// Whether the name at `at` is declared here rather than used: a
/// variant of an enum or a field of a struct, which opens a braced
/// item.
fn declares_name(code: &str, at: usize) -> bool {
    let bytes = code.as_bytes();
    let mut j = at;
    while j > 0 && bytes[j - 1].is_ascii_whitespace() {
        j -= 1;
    }
    if j == 0 || !matches!(bytes[j - 1], b'{' | b',') {
        return false;
    }
    let (mut braces, mut parens) = (0i32, 0i32);
    for back in (0..j).rev() {
        match bytes[back] {
            b'}' => braces += 1,
            b')' => parens += 1,
            b'(' => parens -= 1,
            b'{' => {
                braces -= 1;
                if braces < 0 && parens == 0 {
                    let start = code[..back].rfind([';', '}']).map_or(0, |p| p + 1);
                    let text = code[start..back].trim_start();
                    return ["enum", "struct", "union"]
                        .iter()
                        .any(|keyword| !words(text, keyword, 0, text.len()).is_empty());
                }
            }
            _ => {}
        }
    }
    false
}

/// Whether a source declares a type of `name`.
fn declares_type(code: &str, name: &str) -> bool {
    ["struct", "enum", "trait", "union", "type"]
        .iter()
        .any(|keyword| {
            words(code, keyword, 0, code.len())
                .iter()
                .any(|&at| ident_at(code, at + keyword.len()) == name)
        })
}

/// Adds to `names` every type a source declares.
fn type_names(code: &str, names: &mut BTreeSet<String>) {
    for keyword in ["struct", "enum", "trait", "union", "type"] {
        for at in words(code, keyword, 0, code.len()) {
            let name = ident_at(code, at + keyword.len());
            if !name.is_empty() {
                names.insert(name.to_string());
            }
        }
    }
}

/// Records, for every braced struct a source declares, each field's
/// type as written, under the struct's name and the field's.
fn field_types(code: &str, fields: &mut BTreeMap<(String, String), String>) {
    for at in words(code, "struct", 0, code.len()) {
        let name = ident_at(code, at + 6);
        if name.is_empty() {
            continue;
        }
        let Some(open) = code[at..].find('{').map(|p| at + p) else {
            continue;
        };
        // A tuple struct, or another item's brace: not a braced one.
        if code[at + 6..open].contains([';', '(', ')']) {
            continue;
        }
        let name = name.to_string();
        let Some(close) = crate::scan::matching(code, open) else {
            continue;
        };
        let body = &code[open + 1..close - 1];
        let mut depth = 0i32;
        let mut start = 0;
        for (k, byte) in body.as_bytes().iter().enumerate() {
            match byte {
                b'(' | b'[' | b'<' | b'{' => depth += 1,
                b')' | b']' | b'>' | b'}' => depth -= 1,
                b',' if depth == 0 => {
                    record_field(&body[start..k], &name, fields);
                    start = k + 1;
                }
                _ => {}
            }
        }
        if start < body.len() {
            record_field(&body[start..], &name, fields);
        }
    }
}

/// Records one field of a struct literal's declaration, `name: Type`.
fn record_field(text: &str, owner: &str, fields: &mut BTreeMap<(String, String), String>) {
    let mut text = text.trim();
    if text.starts_with('#') {
        return;
    }
    if let Some(rest) = text.strip_prefix("pub")
        && rest.starts_with(char::is_whitespace)
    {
        text = rest.trim_start();
    }
    let text = text.strip_prefix("(crate)").map_or(text, str::trim_start);
    let name = ident_at(text, 0);
    if name.is_empty() {
        return;
    }
    let rest = text[name.len()..].trim_start();
    if let Some(ty) = rest.strip_prefix(':') {
        fields.insert((owner.to_string(), name.to_string()), ty.trim().to_string());
    }
}

/// The identifier that starts at `from`, over leading whitespace.
fn ident_at(code: &str, from: usize) -> &str {
    let bytes = code.as_bytes();
    let mut start = from;
    while start < bytes.len() && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    let mut end = start;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    &code[start..end]
}

/// One source's `use` items, read into what they bind.
struct Uses {
    /// The spans of the `use` items.
    items: Vec<(usize, usize)>,
    /// Each leaf: the name it binds, the path it denotes and the
    /// name's offset.
    leaves: Vec<(String, Vec<String>, usize)>,
    /// The leaves bound by a public `use`, which another module of the
    /// crate can reach by path: a re-export.
    public: Vec<usize>,
    /// Each glob: the path it imports everything of, and the star's
    /// offset.
    globs: Vec<(Vec<String>, usize)>,
}

/// A token of a `use` item's tree; an identifier carries its offset.
#[derive(Clone, Copy, PartialEq)]
enum Token {
    Ident(usize),
    Colon,
    Open,
    Close,
    Comma,
    Star(usize),
}

impl Token {
    fn lex(text: &str, base: usize) -> Vec<Self> {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b':' if bytes.get(i + 1) == Some(&b':') => {
                    out.push(Self::Colon);
                    i += 2;
                }
                b'{' => {
                    out.push(Self::Open);
                    i += 1;
                }
                b'}' => {
                    out.push(Self::Close);
                    i += 1;
                }
                b',' => {
                    out.push(Self::Comma);
                    i += 1;
                }
                b'*' => {
                    out.push(Self::Star(base + i));
                    i += 1;
                }
                byte if byte.is_ascii_alphanumeric() || byte == b'_' => {
                    out.push(Self::Ident(base + i));
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                    {
                        i += 1;
                    }
                }
                _ => i += 1,
            }
        }
        out
    }
}

impl Uses {
    fn of(src: &Source) -> Self {
        let code = &src.code;
        let mut uses = Self {
            items: Vec::new(),
            leaves: Vec::new(),
            public: Vec::new(),
            globs: Vec::new(),
        };
        for at in words(code, "use", 0, code.len()) {
            let before = code[..at].trim_end();
            // Item position: after another item, or opening one under
            // `pub` or `pub(..)`. `impl Trait for ..` follows a `>`,
            // which a return type's arrow does not.
            let item = before.is_empty()
                || before.ends_with([';', '{', '}'])
                || before.ends_with(')')
                || before.ends_with("pub")
                || before.ends_with(">");
            if !item {
                continue;
            }
            let Some(len) = code[at..].find(';') else {
                continue;
            };
            let end = at + len;
            uses.items.push((at, end + 1));
            let first = uses.leaves.len();
            uses.tree(code, &[], &Token::lex(&code[at + 3..end], at + 3));
            if before.ends_with("pub") || before.ends_with(')') {
                uses.public.extend(first..uses.leaves.len());
            }
        }
        // `extern crate name;` and `extern crate name as other;`: the
        // crate's name, bound under the other where there is one.
        for at in words(code, "extern", 0, code.len()) {
            let rest = &code[at + 6..];
            let lead = rest.len() - rest.trim_start().len();
            let Some(body) = rest[lead..].strip_prefix("crate") else {
                continue;
            };
            let name = ident_at(body, 0);
            if name.is_empty() {
                continue;
            }
            let name_at = body.len() - body.trim_start().len();
            let after = body[name_at + name.len()..].trim_start();
            let bound = if after.starts_with("as") {
                ident_at(after, 2)
            } else {
                name
            };
            if !bound.is_empty() {
                uses.leaves
                    .push((bound.to_string(), vec![name.to_string()], at + 6 + lead));
            }
        }
        uses
    }

    /// Binds one comma-free run of the tree, under `prefix`.
    fn tree(&mut self, code: &str, prefix: &[String], tokens: &[Token]) {
        let mut path = prefix.to_vec();
        let mut offset = None;
        let mut opened = false;
        // A leading `::` names the root: nothing to bind.
        let mut i = usize::from(tokens.first() == Some(&Token::Colon));
        loop {
            match tokens.get(i) {
                Some(Token::Ident(at)) => {
                    let at = *at;
                    let name = ident_at(code, at);
                    if name == "self" && !path.is_empty() {
                        // `{ self, .. }` binds the prefix's own last
                        // segment; a path's own head it is not.
                        if let Some(last) = path.last().cloned() {
                            self.leaves.push((last, path.clone(), at));
                        }
                        opened = true;
                        i += 1;
                        continue;
                    }
                    let renamed = tokens.get(i + 1).is_some_and(
                        |next| matches!(next, Token::Ident(p) if ident_at(code, *p) == "as"),
                    );
                    if renamed {
                        // `.. as rename`: the renamed leaf, at its own name.
                        let rename = match tokens.get(i + 2) {
                            Some(Token::Ident(p)) => ident_at(code, *p).to_string(),
                            _ => name.to_string(),
                        };
                        let mut full = path.clone();
                        full.push(name.to_string());
                        self.leaves.push((rename, full, at));
                        opened = true;
                        i += 3;
                        continue;
                    }
                    path.push(name.to_string());
                    offset = Some(at);
                    i += 1;
                }
                Some(Token::Open) => {
                    // The group's own close, past any nested group, and
                    // its members, split at the commas of its own depth.
                    let mut depth = 1usize;
                    let mut close = None;
                    let mut start = i + 1;
                    let mut members = Vec::new();
                    for (k, token) in tokens.iter().enumerate().skip(i + 1) {
                        match token {
                            Token::Open => depth += 1,
                            Token::Close => {
                                depth -= 1;
                                if depth == 0 {
                                    close = Some(k);
                                    break;
                                }
                            }
                            Token::Comma if depth == 1 => {
                                members.push((start, k));
                                start = k + 1;
                            }
                            _ => {}
                        }
                    }
                    let Some(close) = close else {
                        break;
                    };
                    if start < close {
                        members.push((start, close));
                    }
                    for (from, to) in members {
                        self.tree(code, &path, &tokens[from..to]);
                    }
                    opened = true;
                    i = close + 1;
                }
                _ => break,
            }
            match tokens.get(i) {
                Some(Token::Colon) => {
                    i += 1;
                    if let Some(Token::Star(at)) = tokens.get(i) {
                        self.globs.push((path.clone(), *at));
                        opened = true;
                        break;
                    }
                }
                _ => break,
            }
        }
        if !opened {
            if let (Some(last), Some(at)) = (path.last().cloned(), offset) {
                self.leaves.push((last, path, at));
            }
        }
    }

    /// A path with its head followed through what the file's `use`
    /// items bind it to and, for a path relative to the crate, every
    /// segment through what any file of the crate re-exports it as — a
    /// re-export in any module, of a re-export, to any depth: whether
    /// any of them did, and whether a re-exported module did.
    fn resolve(&self, path: &[String], krate: &Krate) -> (Vec<String>, bool, bool) {
        let mut path = path.to_vec();
        let (mut bound, mut via_module) = (false, false);
        for _ in 0..16 {
            let Some(head) = path.first().cloned() else {
                break;
            };
            if let Some((_, to, _)) = self.leaves.iter().find(|(name, _, _)| *name == head) {
                let mut full = to.clone();
                full.extend_from_slice(&path[1..]);
                path = full;
                bound = true;
                continue;
            }
            // An alias of the crate's own root is the root.
            if !RELATIVE.contains(&head.as_str())
                && krate
                    .aliases
                    .get(&head)
                    .is_some_and(|to| to.len() == 1 && to[0] == "crate")
            {
                path[0] = "crate".to_string();
                bound = true;
                continue;
            }
            if !RELATIVE.contains(&head.as_str()) {
                break;
            }
            let reexported = (1..path.len()).find(|&k| {
                krate
                    .aliases
                    .get(&path[k])
                    .is_some_and(|to| to.as_slice() != &path[k..])
            });
            let Some(k) = reexported else {
                break;
            };
            let mut full = krate.aliases[&path[k]].clone();
            full.extend_from_slice(&path[k + 1..]);
            path = full;
            bound = true;
            via_module = true;
        }
        (path, bound, via_module)
    }
}
/// The grantless-launch code keeps its one home: named only where the
/// driver defines and raises it (a grant with no scope) and the binary
/// maps it, never anywhere else.
fn no_grant_unreachable(product: &[&Source]) -> Result<String, String> {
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
