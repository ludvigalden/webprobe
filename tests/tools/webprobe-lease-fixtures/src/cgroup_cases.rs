//! The cgroup fixtures: synthetic trees for the walk and the slice,
//! and live cases on this host with stand-in children only. A live
//! case removes the cgroups it created and touches no other.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use webprobe_lease::{
    CPU_PERIOD_US, Class, Error, Grant, Hierarchy, LeaseRequest, Ledger, Outcome, Parent, Probes,
    ProcRoots, Program, REMEDY, Request, SLICE, Source, Stream, TERM_GRACE_MS, delegation, launch,
    now_ms,
};

use crate::probe_cases::copy_tree;
use crate::{Report, Scratch, TOOL_FAILURE, child, euid, locate_shape};

const CGROUP: &str = "tests/fixtures/lease/cgroup";
const PROBE_BASE: &str = "tests/fixtures/lease/probe/base";
/// The real hierarchy root.
const HOST_CGROUP: &str = "/sys/fs/cgroup";

/// The smallest reservation whose scope a page-faulting stand-in
/// pushes past `memory.max` (1.5× = 6 MiB) despite the `memory.high`
/// throttle at 1.25×; larger scopes throttle such a child indefinitely.
const HOG_RESERVE_MIB: u64 = 4;
const HOG_MIB: u64 = 16;
const HOG_TIMEOUT_MS: u64 = 30_000;
const WAIT_TIMEOUT_MS: u64 = 60_000;

struct Row {
    case: String,
    outcome: String,
    pairs: Vec<(String, String)>,
}

impl Row {
    fn all(&self, key: &str) -> impl Iterator<Item = &str> {
        self.pairs
            .iter()
            .filter(move |(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.all(key).next()
    }
}

fn manifest(path: &Path) -> Result<Vec<Row>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut rows: Vec<Row> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = |why: String| format!("{}:{}: {why}", path.display(), n + 1);
        let mut words = line.split_whitespace();
        let (Some(case), Some(outcome)) = (words.next(), words.next()) else {
            return Err(at("expected `case outcome …`".to_string()));
        };
        let mut pairs = Vec::new();
        for word in words {
            let Some((k, v)) = word.split_once('=') else {
                return Err(at(format!("bad pair {word:?}")));
            };
            pairs.push((k.to_string(), v.to_string()));
        }
        if rows.iter().any(|r| r.case == case) {
            return Err(at(format!("duplicate case {case}")));
        }
        rows.push(Row {
            case: case.to_string(),
            outcome: outcome.to_string(),
            pairs,
        });
    }
    if rows.is_empty() {
        return Err(format!("{}: no rows: vacuous", path.display()));
    }
    Ok(rows)
}

pub(crate) fn run(report: &mut Report, scratch: &Scratch) {
    let base = scratch.dir.join("cgroup");
    match manifest(&Path::new(CGROUP).join("walk.txt")) {
        Ok(rows) => {
            report.check("cgroup-walk-census", walk_census(&rows));
            for row in &rows {
                let tree = base.join(format!("walk-{}", row.case));
                if row.get("ro").is_some() && euid() == 0 {
                    report.elide(
                        &format!("cgroup-walk-{}", row.case),
                        "uid 0 writes through any mode bit: read-only is indeterminate here",
                    );
                    continue;
                }
                report.check(&format!("cgroup-walk-{}", row.case), walk(row, &tree));
            }
        }
        Err(why) => report.check("cgroup-walk-manifest", Err(why)),
    }
    match manifest(&Path::new(CGROUP).join("slice.txt")) {
        Ok(rows) => {
            for row in &rows {
                let tree = base.join(format!("slice-{}", row.case));
                report.check(&format!("cgroup-slice-{}", row.case), slice(row, &tree));
            }
        }
        Err(why) => report.check("cgroup-slice-manifest", Err(why)),
    }
    live(report, &base.join("live"));
}

// ---- synthetic walk ----

fn walk_census(rows: &[Row]) -> Result<(), String> {
    let outcomes: BTreeSet<&str> = rows.iter().map(|r| r.outcome.as_str()).collect();
    for needed in ["ok", "cgroup-delegation-missing", "probe-unreadable"] {
        if !outcomes.contains(needed) {
            return Err(format!("no {needed} row"));
        }
    }
    if !rows.iter().any(|r| r.get("selects") == Some("/")) {
        return Err("no row selects the root".to_string());
    }
    Ok(())
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

fn cg_dir(tree: &Path, rel: &str) -> PathBuf {
    let below = rel.trim_start_matches('/');
    if below.is_empty() {
        tree.join("cgroup")
    } else {
        tree.join("cgroup").join(below)
    }
}

fn walk(row: &Row, tree: &Path) -> Result<(), String> {
    let me = row.get("self").ok_or("no self=")?;
    let line = if me == "v1" {
        "1:name=systemd:/u\n".to_string()
    } else {
        format!("0::{me}\n")
    };
    write(&tree.join("proc/self/cgroup"), &line)?;
    for spec in row.all("cg") {
        let [rel, controllers, kind, procs] = spec.split(',').collect::<Vec<_>>()[..] else {
            return Err(format!("bad cg={spec}"));
        };
        let dir = cg_dir(tree, rel);
        let controllers = if controllers == "-" {
            String::new()
        } else {
            controllers.replace('+', " ")
        };
        write(&dir.join("cgroup.controllers"), &format!("{controllers}\n"))?;
        write(&dir.join("cgroup.subtree_control"), "\n")?;
        if kind != "-" {
            write(&dir.join("cgroup.type"), &format!("{kind}\n"))?;
        }
        let n: usize = procs.parse().map_err(|_| format!("bad procs in {spec}"))?;
        let pids: String = (0..n).map(|i| format!("{}\n", 1000 + i)).collect();
        write(&dir.join("cgroup.procs"), &pids)?;
    }
    if let Some(rel) = row.get("ro") {
        use std::os::unix::fs::PermissionsExt;
        let file = cg_dir(tree, rel).join("cgroup.subtree_control");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).map_err(|e| e.to_string())?;
    }
    for rel in row.all("remove") {
        let path = tree.join("cgroup").join(rel);
        fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let roots = ProcRoots::at(tree.join("proc"), tree.join("cgroup"));
    match (delegation(&roots), row.outcome.as_str()) {
        (Ok(d), "ok") => {
            let want = row.get("selects").ok_or("no selects=")?;
            if d.rel != want || d.dir != cg_dir(tree, want) {
                return Err(format!(
                    "selected {} ({}), want {want}",
                    d.rel,
                    d.dir.display()
                ));
            }
            let last = d.examined.last().map(|c| c.rel.as_str());
            if last != Some(want)
                || d.examined[..d.examined.len() - 1]
                    .iter()
                    .any(|c| c.rejected.is_none())
            {
                return Err(format!("examined {:?}", d.examined));
            }
            Ok(())
        }
        (Err(e), want) if e.code() == want => {
            if let Some(file) = row.get("file") {
                let expect = if file.starts_with("proc/") {
                    tree.join(file)
                } else {
                    tree.join("cgroup").join(file)
                };
                if e.path() != Some(expect.as_path()) {
                    return Err(format!(
                        "{e} names {:?}, want {}",
                        e.path(),
                        expect.display()
                    ));
                }
            }
            if want == "cgroup-delegation-missing" && !e.to_string().contains(REMEDY) {
                return Err(format!("{e} carries no remedy"));
            }
            Ok(())
        }
        (Ok(d), want) => Err(format!("selected {}, want {want}", d.rel)),
        (Err(e), want) => Err(format!("{e}, want {want}")),
    }
}

// ---- synthetic parent slice ----

/// The probe base with cgroup-v2 control files: run.scope is busy and
/// user.slice is the delegated ancestor.
fn slice_tree(tree: &Path) -> Result<(PathBuf, PathBuf), String> {
    copy_tree(Path::new(PROBE_BASE), tree)?;
    let user = tree.join("cgroup/host.slice/user.slice");
    let run = user.join("run.scope");
    for (dir, procs) in [(&run, "4242\n"), (&user, "")] {
        write(&dir.join("cgroup.controllers"), "cpu memory pids\n")?;
        write(&dir.join("cgroup.type"), "domain\n")?;
        write(&dir.join("cgroup.procs"), procs)?;
    }
    write(&run.join("cgroup.subtree_control"), "\n")?;
    write(&user.join("cgroup.subtree_control"), "cpu memory pids\n")?;
    Ok((user.clone(), user.join(SLICE)))
}

fn slice(row: &Row, tree: &Path) -> Result<(), String> {
    let (user, dir) = slice_tree(tree)?;
    let get = |k: &str| row.get(k).ok_or(format!("no {k}="));
    write(&dir.join("memory.max"), &format!("{}\n", get("mem")?))?;
    write(
        &dir.join("cpu.max"),
        &format!("{}\n", get("cpu")?.replace('_', " ")),
    )?;
    write(
        &dir.join("cgroup.subtree_control"),
        &format!("{}\n", get("sub")?.replace('+', " ")),
    )?;
    let ledger = locate_shape(&tree.join("ledger").to_string_lossy(), "nested")
        .map_err(|e| e.to_string())?;
    let source = Source::Proc(ProcRoots::at(tree.join("proc"), tree.join("cgroup")));
    let first = ledger.parent_slice(&source);
    let outcome = match (row.get("drift"), first) {
        (None, r) => r,
        (Some(drift), Ok(parent)) => {
            match drift {
                "mem" => write(&dir.join("memory.max"), "max\n")?,
                "cpu" => write(&dir.join("cpu.max"), "max 100000\n")?,
                "gone" => fs::remove_dir_all(&dir).map_err(|e| e.to_string())?,
                "above" => write(&user.join("cgroup.subtree_control"), "cpu pids\n")?,
                "sub" => write(&dir.join("cgroup.subtree_control"), "memory\n")?,
                other => return Err(format!("unknown drift {other}")),
            }
            parent.verify().map(|()| parent)
        }
        (Some(_), Err(e)) => return Err(format!("the slice before drift: {e}")),
    };
    match (outcome, row.outcome.as_str()) {
        (Ok(parent), "ok") => {
            let reused = if parent.reused { "yes" } else { "no" };
            if Some(reused) != row.get("reused") {
                return Err(format!("reused={reused}"));
            }
            if parent.rel != "/host.slice/user.slice/webprobe.slice"
                || parent.memory_max_bytes != 3_276_800_000
                || parent.cpu_quota_us != 320_000
                || parent.cpu_stat() != dir.join("cpu.stat")
            {
                return Err(format!("{parent:?}"));
            }
            let read = |f: &str| fs::read_to_string(dir.join(f)).map(|s| s.trim().to_string());
            let mem = read("memory.max").map_err(|e| e.to_string())?;
            let cpu = read("cpu.max")
                .map_err(|e| e.to_string())?
                .replace(' ', "_");
            if Some(mem.as_str()) != row.get("mem-after")
                || Some(cpu.as_str()) != row.get("cpu-after")
            {
                return Err(format!("limits after: {mem} / {cpu}"));
            }
            Ok(())
        }
        (Err(e), want) if e.code() == want => {
            if want == "cgroup-delegation-missing" && !e.to_string().contains(REMEDY) {
                return Err(format!("{e} carries no remedy"));
            }
            if let Some(file) = row.get("file") {
                if e.path() != Some(tree.join(file).as_path()) {
                    return Err(format!("{e} names {:?}", e.path()));
                }
            }
            println!("  slice {}: {e}", row.case);
            Ok(())
        }
        (Ok(p), want) => Err(format!("ok (reused {}), want {want}", p.reused)),
        (Err(e), want) => Err(format!("{e}, want {want}")),
    }
}

// ---- live ----

/// The cgroups a live case created, removed at the end whatever
/// happened. The slice is removed only if this run created it and no
/// one else's scope is inside it.
struct Created {
    slice: Option<PathBuf>,
    scopes: Vec<PathBuf>,
}

impl Created {
    fn cleanup(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        for dir in &self.scopes {
            if !dir.exists() {
                continue;
            }
            let _ = fs::write(dir.join("cgroup.kill"), "1");
            let until = Instant::now() + Duration::from_secs(5);
            while populated(dir) && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(50));
            }
            if let Err(e) = fs::remove_dir(dir) {
                problems.push(format!("{}: {e}", dir.display()));
            }
        }
        if let Some(slice) = &self.slice {
            if let Err(e) = fs::remove_dir(slice) {
                println!("  the slice this run created stays: {e}");
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }
}

pub(crate) fn populated(dir: &Path) -> bool {
    fs::read_to_string(dir.join("cgroup.events"))
        .map(|t| t.lines().any(|l| l == "populated 1"))
        .unwrap_or(false)
}

/// Whether this host mounts cgroup v1, where the slice and its scopes
/// are kept once per hierarchy.
fn host_legacy() -> bool {
    ProcRoots::host().hierarchy() == Hierarchy::Legacy
}

/// A host the live witnesses can run on: cgroup v2, or cgroup v1 with
/// its `memory`, `cpu` and `cpuacct` hierarchies.
pub(crate) fn host_live() -> Result<(), String> {
    if host_legacy() {
        return Ok(());
    }
    let line = fs::read_to_string("/proc/self/cgroup").map_err(|e| e.to_string())?;
    if !line.lines().any(|l| l.starts_with("0::")) {
        return Err("no cgroup v2 hierarchy".to_string());
    }
    if !Path::new(HOST_CGROUP).join("cgroup.controllers").exists() {
        return Err(format!("{HOST_CGROUP} is not a cgroup2 mount"));
    }
    Ok(())
}

fn live(report: &mut Report, dir: &Path) {
    if let Err(why) = host_live() {
        // A Linux host with neither cgroup layout is refused by the
        // product; the live witnesses cannot run here.
        report.elide("cgroup-live", &why);
        return;
    }
    if host_legacy() {
        // The witnesses below read cgroup v2 files by name; a v1 host
        // has its own, over the same slice and scopes.
        live_legacy(report, dir);
        return;
    }
    let existed = Path::new(HOST_CGROUP).exists() && slice_dir_now().is_some_and(|d| d.exists());
    let mut created = Created {
        slice: None,
        scopes: Vec::new(),
    };
    report.check("cgroup-live-walk", live_walk());
    let parent = match live_slice(dir, existed, &mut created) {
        Ok(p) => {
            report.check("cgroup-live-slice", Ok(()));
            Some(p)
        }
        Err(why) => {
            report.check("cgroup-live-slice", Err(why));
            None
        }
    };
    if let Some(parent) = parent {
        report.check("cgroup-live-systemd-tolerance", live_tolerance(&parent));
        report.check(
            "cgroup-live-scope",
            live_scope(&dir.join("scope"), &parent, &mut created),
        );
        report.check(
            "cgroup-live-cpu-usec",
            live_cpu_usec(&dir.join("cpu"), &parent, &mut created),
        );
        report.check(
            "cgroup-live-launch-placement",
            live_placement(&dir.join("placement"), &parent, &mut created),
        );
        report.check(
            "cgroup-live-scope-exists",
            live_scope_exists(&dir.join("exists"), &parent, &mut created),
        );
        report.check(
            "cgroup-live-term-grace",
            live_term_grace(&dir.join("grace"), &parent, &mut created),
        );
        report.check(
            "cgroup-live-over-reservation",
            live_over_reservation(&dir.join("over"), &parent, &mut created),
        );
    }
    report.check("cgroup-live-cleanup", created.cleanup());
}

/// The live witnesses of a cgroup v1 host: the slice with the budget in
/// every hierarchy, a scope's limits and its child's placement in all
/// of them, release, and the over-reservation kill.
fn live_legacy(report: &mut Report, dir: &Path) {
    let mut created = Created {
        slice: None,
        scopes: Vec::new(),
    };
    let ledger = match ledger_at(dir) {
        Ok(ledger) => ledger,
        Err(why) => {
            report.check("cgroup-legacy-slice", Err(why));
            return;
        }
    };
    let parent = match ledger.parent_slice(&Source::host()) {
        Ok(parent) => parent,
        Err(e) => {
            report.check("cgroup-legacy-slice", Err(e.to_string()));
            return;
        }
    };
    report.check("cgroup-legacy-slice", legacy_slice(&parent));
    report.check(
        "cgroup-legacy-scope",
        legacy_scope(&dir.join("scope"), &parent, &mut created),
    );
    report.check(
        "cgroup-legacy-cpu-usec",
        live_cpu_usec(&dir.join("cpu"), &parent, &mut created),
    );
    report.check(
        "cgroup-legacy-over-reservation",
        live_over_reservation(&dir.join("over"), &parent, &mut created),
    );
    report.check("cgroup-legacy-cleanup", legacy_cleanup(&created));
}

/// The slice exists in every hierarchy, with the budget as its memory
/// limit and CFS quota.
fn legacy_slice(parent: &Parent) -> Result<(), String> {
    let siblings = parent.legacy.as_ref().ok_or("the slice names no copies")?;
    for dir in [&parent.dir, &siblings.cpu, &siblings.cpuacct] {
        if !dir.is_dir() {
            return Err(format!("{} is missing", dir.display()));
        }
    }
    let limit: u64 = read_trim(&parent.dir.join("memory.limit_in_bytes"))?
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())?;
    if limit > parent.memory_max_bytes || parent.memory_max_bytes - limit >= 4096 {
        return Err(format!(
            "memory.limit_in_bytes {limit}, want {}",
            parent.memory_max_bytes
        ));
    }
    let quota = read_trim(&siblings.cpu.join("cpu.cfs_quota_us"))?;
    let period = read_trim(&siblings.cpu.join("cpu.cfs_period_us"))?;
    if quota != parent.cpu_quota_us.to_string() || period != CPU_PERIOD_US.to_string() {
        return Err(format!(
            "cfs quota {quota} over {period}, want {} over {CPU_PERIOD_US}",
            parent.cpu_quota_us
        ));
    }
    parent.verify().map_err(|e| e.to_string())
}

/// A scope's limits as set, its child in the scope in every hierarchy,
/// and release: the child ended, the peak read, every copy removed.
fn legacy_scope(dir: &Path, parent: &Parent, created: &mut Created) -> Result<(), String> {
    let ledger = ledger_at(dir)?;
    let mut grant = granted(&ledger, parent, "scope", 96, 250)?;
    let id = grant.id();
    created.scopes.push(parent.dir.join(format!("{id}.scope")));
    let scope = grant.attach_scope(parent).map_err(|e| e.to_string())?;
    let sdir = scope.dir().to_path_buf();
    let procs = scope.procs_files();
    if procs.len() < 2 || procs[0] != sdir.join("cgroup.procs") {
        return Err(format!("the scope's procs files are {procs:?}"));
    }
    let copies: Vec<PathBuf> = procs
        .iter()
        .filter_map(|file| file.parent().map(Path::to_path_buf))
        .collect();
    let mib = 96u64 << 20;
    let limit = read_trim(&sdir.join("memory.limit_in_bytes"))?;
    let soft = read_trim(&sdir.join("memory.soft_limit_in_bytes"))?;
    if limit != (mib * 3 / 2).to_string() || soft != (mib * 5 / 4).to_string() {
        return Err(format!("memory limit {limit}, soft limit {soft}"));
    }
    let cpu = copies
        .iter()
        .find(|dir| dir.join("cpu.cfs_quota_us").is_file())
        .ok_or("no copy holds a CFS quota")?;
    let quota = read_trim(&cpu.join("cpu.cfs_quota_us"))?;
    if quota != "25000" {
        return Err(format!("cfs quota {quota}, want 25000"));
    }
    let rel = format!("{}/{id}.scope", parent.rel);
    if grant.record().cgroup_path.as_deref() != Some(rel.as_str()) {
        return Err(format!(
            "record cgroup_path {:?}",
            grant.record().cgroup_path
        ));
    }
    let mut child = launched(&grant, &["sleep", "30"])?;
    let pid = child.id();
    let scope = grant.scope().ok_or("no scope")?;
    let placed = scope.cgroup_of(pid).map_err(|e| e.to_string())?;
    if placed != rel {
        return Err(format!("the child runs in {placed}, not {rel}"));
    }
    for file in &procs {
        let listed = read_trim(file)?;
        if listed != pid.to_string() {
            return Err(format!("{} lists {listed:?}", file.display()));
        }
    }
    let mut sink = |_: &webprobe_lease::Progress| {};
    let released = grant.release(&mut sink).map_err(|e| e.to_string())?;
    let status = child.wait().map_err(|e| e.to_string())?;
    if status.signal() != Some(libc::SIGTERM) {
        return Err(format!("the child ended {status:?}, want SIGTERM"));
    }
    let peak = released.peak_bytes.ok_or("no peak")?;
    if peak == 0 || peak > mib * 3 / 2 {
        return Err(format!("peak {peak}"));
    }
    // The scope's CPU counter is read at release (`cpu.stat` under v2,
    // `cpuacct.usage` under v1): a sleeping child burns almost nothing,
    // but a counter that cannot be read is `None`, never a zero.
    let cpu = released.cpu_usec.ok_or("no cpu_usec")?;
    if cpu > 5_000_000 {
        return Err(format!("a sleeping child used {cpu} us of CPU"));
    }
    if let Some(left) = copies.iter().find(|dir| dir.exists()) {
        return Err(format!("{} outlived release", left.display()));
    }
    Ok(())
}

/// No scope this run created is left in any hierarchy.
fn legacy_cleanup(created: &Created) -> Result<(), String> {
    let left: Vec<String> = created
        .scopes
        .iter()
        .filter(|dir| dir.exists())
        .map(|dir| dir.display().to_string())
        .collect();
    if left.is_empty() {
        Ok(())
    } else {
        Err(format!("left behind: {}", left.join(", ")))
    }
}

/// The slice directory the walk would use on this host now.
fn slice_dir_now() -> Option<PathBuf> {
    delegation(&ProcRoots::host())
        .ok()
        .map(|d| d.dir.join(SLICE))
}

fn live_walk() -> Result<(), String> {
    let d = delegation(&ProcRoots::host()).map_err(|e| e.to_string())?;
    let me = fs::read_to_string("/proc/self/cgroup").map_err(|e| e.to_string())?;
    let me = me
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or("no 0:: line")?
        .to_string();
    for c in &d.examined {
        println!(
            "  walk: {} {}",
            c.rel,
            c.rejected.as_deref().unwrap_or("SELECTED")
        );
    }
    // This process is a member of its own cgroup, so the walk must pass
    // it over and choose a strict, process-free ancestor.
    if d.rel == me || !me.starts_with(&d.rel) {
        return Err(format!("selected {} from {me}", d.rel));
    }
    if d.rel != "/" {
        let procs = fs::read_to_string(d.dir.join("cgroup.procs")).map_err(|e| e.to_string())?;
        if !procs.trim().is_empty() {
            return Err(format!("{} holds processes", d.rel));
        }
    }
    Ok(())
}

pub(crate) fn ledger_at(dir: &Path) -> Result<Ledger, String> {
    fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    locate_shape(&dir.join("ledger").to_string_lossy(), "nested").map_err(|e| e.to_string())
}

fn live_slice(dir: &Path, existed: bool, created: &mut Created) -> Result<Parent, String> {
    let ledger = ledger_at(dir)?;
    let parent = ledger
        .parent_slice(&Source::host())
        .map_err(|e| e.to_string())?;
    if !existed {
        created.slice = Some(parent.dir.clone());
    }
    let mem = fs::read_to_string(parent.dir.join("memory.max")).map_err(|e| e.to_string())?;
    let cpu = fs::read_to_string(parent.dir.join("cpu.max")).map_err(|e| e.to_string())?;
    let page = 4096;
    let mem: u64 = mem
        .trim()
        .parse()
        .map_err(|_| format!("memory.max {mem:?}"))?;
    if mem > parent.memory_max_bytes || parent.memory_max_bytes - mem >= page {
        return Err(format!("memory.max {mem} for {}", parent.memory_max_bytes));
    }
    if cpu.trim() != format!("{} {CPU_PERIOD_US}", parent.cpu_quota_us) {
        return Err(format!("cpu.max {cpu:?}"));
    }
    println!(
        "  slice: {} memory.max {mem} cpu.max {} ({})",
        parent.rel,
        cpu.trim(),
        if parent.reused { "reused" } else { "set" }
    );
    // A second call finds it in place and leaves it alone.
    let again = ledger
        .parent_slice(&Source::host())
        .map_err(|e| e.to_string())?;
    if !again.reused {
        return Err("a second call rewrote a slice whose limits held".to_string());
    }
    Ok(parent)
}

/// Starts a transient unit beside the slice so systemd realizes the
/// delegated subtree, then checks that the foreign slice and its caps
/// survived.
fn live_tolerance(parent: &Parent) -> Result<(), String> {
    let out = Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet", "true"])
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            return Err(format!(
                "systemd-run --user --scope: {} {}",
                o.status,
                String::from_utf8_lossy(&o.stderr).trim()
            ));
        }
        Err(e) => return Err(format!("systemd-run: {e}")),
    }
    parent.verify().map_err(|e| e.to_string())?;
    println!("  tolerance: the slice and its caps held after a transient user unit");
    Ok(())
}

/// A scratch ledger with a fresh CPU history from the slice's counter,
/// and a granted request.
fn granted<'l>(
    ledger: &'l Ledger,
    parent: &Parent,
    label: &str,
    mib: u64,
    millicores: u64,
) -> Result<webprobe_lease::Grant<'l>, String> {
    granted_at(ledger, parent, label, mib, millicores, "/nonexistent/run")
}

/// [`granted`] for a run whose directory is `artifact`.
pub(crate) fn granted_at<'l>(
    ledger: &'l Ledger,
    parent: &Parent,
    label: &str,
    mib: u64,
    millicores: u64,
    artifact: &str,
) -> Result<webprobe_lease::Grant<'l>, String> {
    let usage = slice_usage_usec(parent)?;
    let now = now_ms().map_err(|e| e.to_string())?;
    fs::write(
        ledger.root().join("usage-history"),
        format!(
            "{{\"schemaVersion\":1,\"at_ms\":{now},\"usage_usec\":{usage},\"ewma_millicores\":0}}\n"
        ),
    )
    .map_err(|e| e.to_string())?;
    let id = ledger.mint().map_err(|e| e.to_string())?;
    let request = Request::new(mib, millicores).ok_or("a zero request")?;
    let req = LeaseRequest::new(id, Class::Light, request, label, artifact)
        .with_wait_timeout_ms(WAIT_TIMEOUT_MS);
    let probes = Probes::new(Source::host(), parent.cpu_stat());
    let mut sink = |_: &webprobe_lease::Progress| {};
    let out = match ledger.request(req, probes, now, &mut sink) {
        Outcome::Queued(t) => t.wait(&mut sink),
        other => other,
    };
    match out {
        Outcome::Granted(g) => Ok(g),
        other => Err(format!("the request ended {}", other.kind())),
    }
}

/// The slice's cumulative CPU time in microseconds: `usage_usec` of
/// its `cpu.stat`, or on a cgroup v1 host its `cpuacct.usage`, which
/// counts nanoseconds.
fn slice_usage_usec(parent: &Parent) -> Result<u64, String> {
    let text = fs::read_to_string(parent.cpu_stat()).map_err(|e| e.to_string())?;
    if parent.legacy.is_some() {
        return text
            .trim()
            .parse::<u64>()
            .map(|nanoseconds| nanoseconds / 1000)
            .map_err(|e| e.to_string());
    }
    text.lines()
        .find_map(|l| l.strip_prefix("usage_usec "))
        .ok_or("no usage_usec")?
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())
}

/// Starts `argv` through the grant's launch, with no standard streams.
pub(crate) fn launched(grant: &Grant<'_>, argv: &[&str]) -> Result<Child, String> {
    let program = Program::new(argv[0])
        .args(&argv[1..])
        .stdin(Stream::Null)
        .stdout(Stream::Null)
        .stderr(Stream::Null);
    launch(grant, program).map_err(|e| format!("{argv:?}: {e}"))
}

fn read_trim(path: &Path) -> Result<String, String> {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Scope limits as set, the child inside it, and release: kill by
/// scope, peak read, record deleted, scope removed, lock kept.
fn live_scope(dir: &Path, parent: &Parent, created: &mut Created) -> Result<(), String> {
    let ledger = ledger_at(dir)?;
    let mut grant = granted(&ledger, parent, "scope", 96, 250)?;
    let id = grant.id();
    created.scopes.push(parent.dir.join(format!("{id}.scope")));
    let scope = grant.attach_scope(parent).map_err(|e| e.to_string())?;
    let sdir = scope.dir().to_path_buf();
    let mib = 96u64 << 20;
    let want = [
        ("memory.high", (mib * 5 / 4).to_string()),
        ("memory.max", (mib * 3 / 2).to_string()),
        ("memory.swap.max", "0".to_string()),
        ("memory.oom.group", "1".to_string()),
        ("cpu.max", format!("25000 {CPU_PERIOD_US}")),
    ];
    for (file, value) in &want {
        let got = read_trim(&sdir.join(file))?;
        if &got != value {
            return Err(format!("{file} = {got}, want {value}"));
        }
    }
    let rel = format!("{}/{id}.scope", parent.rel);
    if grant.record().cgroup_path.as_deref() != Some(rel.as_str()) {
        return Err(format!(
            "record cgroup_path {:?}",
            grant.record().cgroup_path
        ));
    }
    let stored = fs::read_to_string(dir.join(format!("ledger/grants/{id}.json")))
        .map_err(|e| e.to_string())?;
    if !stored.contains(&format!("\"cgroup_path\":\"{rel}\"")) {
        return Err(format!(
            "the stored record does not name the scope: {stored}"
        ));
    }
    if grant.attach_scope(parent).is_ok() {
        return Err("a second scope was attached".to_string());
    }
    let mut child = launched(&grant, &["sleep", "30"])?;
    let pid = child.id() as i32;
    let pids = grant
        .scope()
        .ok_or("no scope")?
        .pids()
        .map_err(|e| e.to_string())?;
    if pids != [pid] {
        return Err(format!("scope pids {pids:?}, want [{pid}]"));
    }
    let mut sink = |_: &webprobe_lease::Progress| {};
    let started = Instant::now();
    let released = grant.release(&mut sink).map_err(|e| e.to_string())?;
    let took = started.elapsed();
    let status = child.wait().map_err(|e| e.to_string())?;
    if status.signal() != Some(libc::SIGTERM) {
        return Err(format!("the child ended {status:?}, want SIGTERM"));
    }
    let peak = released.peak_bytes.ok_or("no peak")?;
    if peak == 0 || peak > mib * 3 / 2 {
        return Err(format!("peak {peak}"));
    }
    // The scope's CPU counter is read at release (`cpu.stat` under v2,
    // `cpuacct.usage` under v1): a sleeping child burns almost nothing,
    // but a counter that cannot be read is `None`, never a zero.
    let cpu = released.cpu_usec.ok_or("no cpu_usec")?;
    if cpu > 5_000_000 {
        return Err(format!("a sleeping child used {cpu} us of CPU"));
    }
    if sdir.exists() {
        return Err("the scope outlived release".to_string());
    }
    if dir.join(format!("ledger/grants/{id}.json")).exists()
        || !dir.join(format!("ledger/grants/{id}.lock")).exists()
    {
        return Err("release left the record or removed the lock".to_string());
    }
    println!(
        "  scope: {rel}; child {pid} ended by SIGTERM in {} ms; peak {peak} B",
        took.as_millis()
    );
    Ok(())
}

/// The scope's CPU time at release (`cpu.stat` `usage_usec` under v2,
/// `cpuacct.usage` over 1000 under v1): a child that spins for a while
/// and exits leaves a counter that release reads, positive and below
/// the wall time the spin took, times the cores it could use.
fn live_cpu_usec(dir: &Path, parent: &Parent, created: &mut Created) -> Result<(), String> {
    let ledger = ledger_at(dir)?;
    let mut grant = granted(&ledger, parent, "cpu", 96, 1000)?;
    let id = grant.id();
    created.scopes.push(parent.dir.join(format!("{id}.scope")));
    grant.attach_scope(parent).map_err(|e| e.to_string())?;
    let started = Instant::now();
    let mut child = launched(
        &grant,
        &[
            "sh",
            "-c",
            "i=0; while [ $i -lt 300000 ]; do i=$((i+1)); done",
        ],
    )?;
    let status = child.wait().map_err(|e| e.to_string())?;
    let wall_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    if !status.success() {
        return Err(format!("the spinning child ended {status:?}"));
    }
    let mut sink = |_: &webprobe_lease::Progress| {};
    let released = grant.release(&mut sink).map_err(|e| e.to_string())?;
    let cpu = released.cpu_usec.ok_or("no cpu_usec")?;
    if cpu < 10_000 || cpu > wall_us.saturating_mul(2) {
        return Err(format!(
            "cpu_usec {cpu} after a spin of {wall_us} us of wall time"
        ));
    }
    println!("  scope cpu: {cpu} us over {wall_us} us of wall time");
    Ok(())
}

/// A stand-in launched through the grant is in the scope before its
/// program runs: the program's first act reads its own cgroup, and its
/// pid is in the scope's `cgroup.procs`. A grant with no scope refuses
/// to launch at all.
fn live_placement(dir: &Path, parent: &Parent, created: &mut Created) -> Result<(), String> {
    let ledger = ledger_at(dir)?;
    let mut grant = granted(&ledger, parent, "placement", 96, 250)?;
    let mut sink = |_: &webprobe_lease::Progress| {};
    let refused = match launch(&grant, Program::new("true")) {
        Err(e) if e.code() == "launch-failed" => Ok(e.to_string()),
        Err(e) => Err(format!("an unscoped launch gave {e}, want launch-failed")),
        Ok(mut c) => {
            let _ = c.wait();
            Err("a grant without a scope launched a child".to_string())
        }
    };
    let refused = match refused {
        Ok(why) => why,
        Err(why) => {
            let _ = grant.release(&mut sink);
            return Err(why);
        }
    };
    created
        .scopes
        .push(parent.dir.join(format!("{}.scope", grant.id())));
    let rel = grant
        .attach_scope(parent)
        .map_err(|e| e.to_string())?
        .rel()
        .to_string();
    let result = (|| {
        let program = Program::new("cat")
            .arg("/proc/self/cgroup")
            .stdin(Stream::Null)
            .stdout(Stream::Piped)
            .stderr(Stream::Null);
        let first = launch(&grant, program)
            .map_err(|e| e.to_string())?
            .wait_with_output()
            .map_err(|e| e.to_string())?;
        let own = String::from_utf8_lossy(&first.stdout).trim().to_string();
        if own != format!("0::{rel}") {
            return Err(format!("the program started in {own:?}, want 0::{rel}"));
        }
        let mut child = launched(&grant, &["sleep", "30"])?;
        let pid = child.id() as i32;
        let procs = read_trim(
            &parent
                .dir
                .join(format!("{}.scope", grant.id()))
                .join("cgroup.procs"),
        );
        let _ = child.kill();
        let _ = child.wait();
        let procs = procs?;
        if procs.lines().map(str::trim).collect::<Vec<_>>() != [pid.to_string()] {
            return Err(format!("cgroup.procs reads {procs:?}, want only {pid}"));
        }
        println!(
            "  placement: unscoped refused ({refused}); program read 0::{rel}; pid {pid} in cgroup.procs"
        );
        Ok(())
    })();
    let released = grant.release(&mut sink).map_err(|e| e.to_string());
    result.and(released.map(drop))
}

/// A scope directory that already exists is never adopted.
fn live_scope_exists(dir: &Path, parent: &Parent, created: &mut Created) -> Result<(), String> {
    let ledger = ledger_at(dir)?;
    let mut grant = granted(&ledger, parent, "exists", 96, 250)?;
    let sdir = parent.dir.join(format!("{}.scope", grant.id()));
    created.scopes.push(sdir.clone());
    fs::create_dir(&sdir).map_err(|e| e.to_string())?;
    let result = match grant.attach_scope(parent) {
        Err(e) if e.code() == "scope-create-failed" => {
            println!("  exists: {e}");
            if grant.record().cgroup_path.is_some() {
                Err("a refused scope was recorded".to_string())
            } else {
                Ok(())
            }
        }
        Err(e) => Err(format!("{e}, want scope-create-failed")),
        Ok(_) => Err("an existing scope directory was adopted".to_string()),
    };
    let mut sink = |_: &webprobe_lease::Progress| {};
    grant.release(&mut sink).map_err(|e| e.to_string())?;
    fs::remove_dir(&sdir).map_err(|e| e.to_string())?;
    result
}

/// A child that ignores SIGTERM is killed through `cgroup.kill` once the
/// grace has passed, and its peer scope's child is untouched.
fn live_term_grace(dir: &Path, parent: &Parent, created: &mut Created) -> Result<(), String> {
    let ledger = ledger_at(dir)?;
    let mut stubborn = granted(&ledger, parent, "stubborn", 96, 250)?;
    created
        .scopes
        .push(parent.dir.join(format!("{}.scope", stubborn.id())));
    stubborn.attach_scope(parent).map_err(|e| e.to_string())?;
    let peer_ledger = ledger_at(&dir.join("peer"))?;
    let mut peer = granted(&peer_ledger, parent, "peer", 96, 250)?;
    created
        .scopes
        .push(parent.dir.join(format!("{}.scope", peer.id())));
    peer.attach_scope(parent).map_err(|e| e.to_string())?;
    let mut child = launched(&stubborn, &["sh", "-c", "trap '' TERM; sleep 30 & wait"])?;
    let mut peer_child = launched(&peer, &["sleep", "30"])?;
    // Let the shell install its trap and start its sleep.
    let until = Instant::now() + Duration::from_secs(5);
    while stubborn
        .scope()
        .ok_or("no scope")?
        .pids()
        .map_err(|e| e.to_string())?
        .len()
        < 2
    {
        if Instant::now() > until {
            return Err("the stubborn child never started".to_string());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(200));
    let mut sink = |_: &webprobe_lease::Progress| {};
    let started = Instant::now();
    stubborn.release(&mut sink).map_err(|e| e.to_string())?;
    let took = started.elapsed().as_millis() as u64;
    let status = child.wait().map_err(|e| e.to_string())?;
    if status.signal() != Some(libc::SIGKILL) {
        return Err(format!("the stubborn child ended {status:?}, want SIGKILL"));
    }
    if took < TERM_GRACE_MS {
        return Err(format!(
            "killed after {took} ms, inside the {TERM_GRACE_MS} ms grace"
        ));
    }
    if peer_child.try_wait().map_err(|e| e.to_string())?.is_some() {
        return Err("the peer grant's child died".to_string());
    }
    peer.release(&mut sink).map_err(|e| e.to_string())?;
    let _ = peer_child.wait();
    println!("  grace: SIGTERM ignored, SIGKILL after {took} ms; the peer's child survived");
    Ok(())
}

/// The over-reservation kill through a real child process: it must
/// exit 4 naming the peak and the reservation, while a peer grant's
/// child lives on.
fn live_over_reservation(dir: &Path, parent: &Parent, created: &mut Created) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let peer_ledger = ledger_at(&dir.join("peer"))?;
    let mut peer = granted(&peer_ledger, parent, "peer", 96, 250)?;
    created
        .scopes
        .push(parent.dir.join(format!("{}.scope", peer.id())));
    peer.attach_scope(parent).map_err(|e| e.to_string())?;
    let mut peer_child = launched(&peer, &["sleep", "60"])?;
    let tree = dir.to_string_lossy().into_owned();
    let path = std::env::var("PATH").unwrap_or_default();
    let out = child(&["__over", &tree], &[("PATH", &path)], None);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    for line in stdout.lines() {
        println!("  over: {line}");
        if let Some(scope) = line.strip_prefix("SCOPE ") {
            created.scopes.push(PathBuf::from(scope));
        }
    }
    let peer_alive = peer_child.try_wait().map_err(|e| e.to_string())?.is_none();
    let mut sink = |_: &webprobe_lease::Progress| {};
    peer.release(&mut sink).map_err(|e| e.to_string())?;
    let _ = peer_child.wait();
    if out.status.code() != Some(4) {
        return Err(format!(
            "exit {:?}, want 4; stderr {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let reservation = HOG_RESERVE_MIB << 20;
    let limit = reservation * 3 / 2;
    let Some(line) = stdout
        .lines()
        .find(|l| l.starts_with("OUTCOME over-reservation-kill"))
    else {
        return Err("no over-reservation-kill outcome".to_string());
    };
    let field = |k: &str| -> Option<u64> {
        line.split_whitespace()
            .find_map(|w| w.strip_prefix(k))
            .and_then(|v| v.parse().ok())
    };
    let peak = field("peak=").ok_or("no peak=")?;
    if field("reservation=") != Some(reservation) || field("limit=") != Some(limit) {
        return Err(format!(
            "{line}: want reservation={reservation} limit={limit}"
        ));
    }
    // memory.max caps the scope, so the peak is at the limit, rounded
    // down to a page at most.
    if peak > limit || limit - peak >= 4096 {
        return Err(format!("peak {peak}, want the {limit} B limit"));
    }
    if !stdout.lines().any(|l| l.starts_with("RELEASED")) {
        return Err("the killed grant was not released".to_string());
    }
    if !peer_alive {
        return Err("the peer grant's child died".to_string());
    }
    Ok(())
}

/// `__over <tree>`: takes a grant with a 4 MiB scope, starts a hog in
/// it, waits for the hog to end, runs one holder round and exits with
/// the report table's exit for the outcome's code.
pub(crate) fn child_over(args: &[String]) -> ExitCode {
    let [tree] = args else {
        eprintln!("__over <tree>");
        return ExitCode::from(TOOL_FAILURE);
    };
    let dir = PathBuf::from(tree);
    let run = || -> Result<(), Error> {
        let ledger = ledger_at(&dir).map_err(|why| Error::RequestInvalid { why })?;
        let parent = ledger.parent_slice(&Source::host())?;
        let mut grant = granted(&ledger, &parent, "over", HOG_RESERVE_MIB, 100)
            .map_err(|why| Error::RequestInvalid { why })?;
        let scope = grant.attach_scope(&parent)?;
        println!("SCOPE {}", scope.dir().display());
        let exe = std::env::current_exe().map_err(|why| Error::Io {
            path: PathBuf::from("/proc/self/exe"),
            why,
        })?;
        let exe = exe.to_string_lossy().into_owned();
        let mut hog = launched(&grant, &[&exe, "__hog", &HOG_MIB.to_string()])
            .map_err(|why| Error::RequestInvalid { why })?;
        let until = Instant::now() + Duration::from_millis(HOG_TIMEOUT_MS);
        let status = loop {
            if let Some(s) = hog.try_wait().map_err(|why| Error::Io {
                path: PathBuf::from("hog"),
                why,
            })? {
                break Some(s);
            }
            if Instant::now() > until {
                break None;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        println!("HOG {status:?}");
        let mut sink = |_: &webprobe_lease::Progress| {};
        let kept = grant.keep(now_ms()?, &mut sink);
        let released = grant.release(&mut sink);
        println!("RELEASED {released:?}");
        if status.is_none() {
            let _ = hog.kill();
        }
        let _ = hog.wait();
        kept.map(drop)
    };
    match run() {
        Ok(()) => {
            println!("OUTCOME held -");
            ExitCode::SUCCESS
        }
        Err(e) => {
            match &e {
                Error::OverReservation {
                    peak_bytes,
                    reservation_bytes,
                    limit_bytes,
                    ..
                } => println!(
                    "OUTCOME {} peak={peak_bytes} reservation={reservation_bytes} limit={limit_bytes}",
                    e.code()
                ),
                _ => println!("OUTCOME {}", e.code()),
            }
            eprintln!("{e}");
            match webprobe_report::Code::ALL
                .iter()
                .find(|c| c.spelling() == e.code())
            {
                Some(c) => ExitCode::from(c.class().code()),
                None => ExitCode::from(TOOL_FAILURE),
            }
        }
    }
}

/// `__hog <mib>`: faults in `<mib>` MiB of anonymous memory, then
/// waits to be killed.
pub(crate) fn child_hog(args: &[String]) -> ExitCode {
    let Some(mib) = args.first().and_then(|m| m.parse::<usize>().ok()) else {
        return ExitCode::from(TOOL_FAILURE);
    };
    let len = mib << 20;
    // SAFETY: an anonymous private mapping; the pointer is only passed
    // back to the kernel.
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if p == libc::MAP_FAILED {
            return ExitCode::from(TOOL_FAILURE);
        }
        libc::madvise(p, len, libc::MADV_POPULATE_WRITE);
        libc::pause();
    }
    ExitCode::SUCCESS
}
