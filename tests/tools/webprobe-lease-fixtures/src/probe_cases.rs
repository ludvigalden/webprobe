//! The host-probe fixtures: synthetic `/proc`- and cgroup-shaped trees,
//! each probed once under a scratch ledger's fence, the CPU-pressure
//! relation, and one live-host probe checked by a second reading.

use std::fs;
use std::path::{Path, PathBuf};

use webprobe_lease::{
    ENV_BUDGET_CPU_PERCENT, ENV_BUDGET_MEMORY_PERCENT, Error, HostProbe, ProcRoots, Source,
};

use crate::{Report, Scratch, child, locate_shape};

/// The probe fixtures and their manifest.
const PROBE: &str = "tests/fixtures/lease/probe";

struct Row {
    case: String,
    outcome: String,
    expect: Vec<(String, String)>,
}

impl Row {
    fn get(&self, key: &str) -> Option<&str> {
        self.expect
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

pub(crate) fn run(report: &mut Report, scratch: &Scratch) {
    let dir = PathBuf::from(PROBE);
    let rows = match manifest(&dir.join("expect.txt")) {
        Ok(rows) if !rows.is_empty() => rows,
        Ok(_) => {
            report.check(
                "probe-manifest",
                Err("no rows: the probe fixtures are vacuous".to_string()),
            );
            return;
        }
        Err(why) => {
            report.check("probe-manifest", Err(why));
            return;
        }
    };
    report.check("probe-census", census(&dir, &rows));
    let base = scratch.dir.join("probe");
    for row in &rows {
        let tree = base.join(&row.case);
        let result = build(&dir, row, &tree).and_then(|()| one(row, &tree));
        report.check(&format!("probe-{}", row.case), result);
    }
    report.check(
        "probe-cpu-psi-report-only",
        cpu_report_only(&dir, &base.join("cpu-psi-relation")),
    );
    report.check(
        "probe-once-per-fence-round",
        once_per_round(&dir, &base.join("fence-round")),
    );
    report.check(
        "probe-budget-overrides",
        budget_overrides(&dir, &base.join("budget")),
    );
    report.check("probe-live-host", live_host(&base.join("live")));
}

/// The budget share overrides, each probed by a child whose environment
/// holds only the row's variables, so the suite's own environment never
/// leaks into a row.
fn budget_overrides(dir: &Path, tree: &Path) -> Result<(), String> {
    let rows = manifest(&dir.join("budget.txt"))?;
    for needed in ["ok", "budget-override-invalid"] {
        if !rows.iter().any(|r| r.outcome == needed) {
            return Err(format!("budget.txt has no {needed} case"));
        }
    }
    copy_tree(&dir.join("base"), tree)?;
    let tree_s = tree.to_string_lossy().into_owned();
    let mut problems = Vec::new();
    for row in &rows {
        let mut env = Vec::new();
        let mut want = Vec::new();
        for (k, v) in &row.expect {
            match k.as_str() {
                "cpu" => env.push((ENV_BUDGET_CPU_PERCENT, v.as_str())),
                "memory" => env.push((ENV_BUDGET_MEMORY_PERCENT, v.as_str())),
                _ => want.push(format!("{k}={v}")),
            }
        }
        let out = child(&["__probe-budget", &tree_s], &env, None);
        let got = String::from_utf8_lossy(&out.stdout).trim_end().to_string();
        let expected = match row.outcome.as_str() {
            "ok" => format!("probed {} bodies=1", want.join(" ")),
            code => {
                let var = row.get("var").ok_or("a refusal row names no var=")?;
                format!("err {code} {var} bodies=0")
            }
        };
        if got == expected {
            println!("  budget {}: {got}", row.case);
        } else {
            problems.push(format!("{}: got {got:?}, want {expected:?}", row.case));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// The child side of [`budget_overrides`]: one fenced probe of `<tree>`
/// under this process's environment, printing the budget and shares or
/// the refusal's code and the variable it names.
pub(crate) fn child_probe_budget(args: &[String]) -> std::process::ExitCode {
    let [tree] = args else {
        eprintln!("__probe-budget <tree>");
        return std::process::ExitCode::from(crate::TOOL_FAILURE);
    };
    let tree = PathBuf::from(tree);
    let mut bodies = 0;
    let result =
        locate_shape(&tree.join("ledger").to_string_lossy(), "nested").and_then(|ledger| {
            ledger.fence_probed("fixture-budget", &roots(&tree), |_, probe| {
                bodies += 1;
                Ok(probe.clone())
            })
        });
    match result {
        Ok(probe) => println!(
            "probed budget={}/{} shares={}/{} bodies={bodies}",
            probe.admission.budget.memory_bytes,
            probe.admission.budget.millicores,
            probe.shares.memory_percent,
            probe.shares.cpu_percent,
        ),
        Err(e) => {
            let text = e.to_string();
            let var = [ENV_BUDGET_CPU_PERCENT, ENV_BUDGET_MEMORY_PERCENT]
                .into_iter()
                .find(|v| text.contains(v))
                .unwrap_or("-");
            println!("err {} {var} bodies={bodies}", e.code());
        }
    }
    std::process::ExitCode::SUCCESS
}

fn manifest(path: &Path) -> Result<Vec<Row>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut rows: Vec<Row> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split_whitespace();
        let (Some(case), Some(outcome)) = (words.next(), words.next()) else {
            return Err(format!(
                "{}:{}: expected `case outcome …`",
                path.display(),
                n + 1
            ));
        };
        let mut expect = Vec::new();
        for word in words {
            let Some((k, v)) = word.split_once('=') else {
                return Err(format!(
                    "{}:{}: bad expectation {word:?}",
                    path.display(),
                    n + 1
                ));
            };
            expect.push((k.to_string(), v.to_string()));
        }
        if rows.iter().any(|r| r.case == case) {
            return Err(format!("{}:{}: {case} listed twice", path.display(), n + 1));
        }
        rows.push(Row {
            case: case.to_string(),
            outcome: outcome.to_string(),
            expect,
        });
    }
    Ok(rows)
}

/// Every overlay directory has a row; every row either has an overlay,
/// removes something, or is the bare base; both outcomes are present.
fn census(dir: &Path, rows: &[Row]) -> Result<(), String> {
    let cases = dir.join("cases");
    let mut problems = Vec::new();
    for entry in fs::read_dir(&cases).map_err(|e| format!("{}: {e}", cases.display()))? {
        let name = entry
            .map_err(|e| e.to_string())?
            .file_name()
            .to_string_lossy()
            .into_owned();
        if !rows.iter().any(|r| r.case == name) {
            problems.push(format!("cases/{name} has no manifest row"));
        }
    }
    for row in rows {
        let overlay = cases.join(&row.case).is_dir();
        if !overlay && row.get("remove").is_none() && row.case != "base" {
            problems.push(format!("{} changes nothing from base", row.case));
        }
    }
    for needed in ["ok", "probe-unreadable"] {
        if !rows.iter().any(|r| r.outcome == needed) {
            problems.push(format!("no {needed} case"));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

fn build(dir: &Path, row: &Row, tree: &Path) -> Result<(), String> {
    copy_tree(&dir.join("base"), tree)?;
    let overlay = dir.join("cases").join(&row.case);
    if overlay.is_dir() {
        copy_tree(&overlay, tree)?;
    }
    if let Some(rel) = row.get("remove") {
        let path = tree.join(rel);
        let removed = if path.is_dir() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
        removed.map_err(|e| format!("remove {}: {e}", path.display()))?;
    }
    Ok(())
}

pub(crate) fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    fs::create_dir_all(to).map_err(|e| format!("{}: {e}", to.display()))?;
    for entry in fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        let dest = to.join(path.file_name().unwrap_or_default());
        if path.is_dir() {
            copy_tree(&path, &dest)?;
        } else {
            fs::copy(&path, &dest).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    Ok(())
}

fn roots(tree: &Path) -> Source {
    Source::Proc(ProcRoots::at(tree.join("proc"), tree.join("cgroup")))
}

/// Probes once under a fresh scratch ledger; the body records that it
/// ran and hands the probe out.
fn probe_in_fence(tree: &Path) -> (Result<HostProbe, Error>, bool) {
    let mut ran = false;
    let result =
        locate_shape(&tree.join("ledger").to_string_lossy(), "nested").and_then(|ledger| {
            ledger.fence_probed("fixture-probe", &roots(tree), |_, probe| {
                ran = true;
                Ok(probe.clone())
            })
        });
    (result, ran)
}

fn one(row: &Row, tree: &Path) -> Result<(), String> {
    let (result, ran) = probe_in_fence(tree);
    match (row.outcome.as_str(), result) {
        ("ok", Ok(probe)) => {
            if !ran {
                return Err("the fenced body did not run".to_string());
            }
            let got = summary(&probe);
            let want: Vec<String> = row.expect.iter().map(|(k, v)| format!("{k}={v}")).collect();
            if got != want {
                return Err(format!("got {got:?}, want {want:?}"));
            }
            println!("  {}: {}", row.case, got.join(" "));
            Ok(())
        }
        ("ok", Err(e)) => Err(format!("refused: {e}")),
        (code, Ok(probe)) => Err(format!(
            "expected {code}, probed {}",
            summary(&probe).join(" ")
        )),
        (code, Err(e)) => {
            if ran {
                return Err("the fenced body ran despite the refusal".to_string());
            }
            if e.code() != code {
                return Err(format!("expected {code}, got {e}"));
            }
            let want = row
                .get("file")
                .map(|rel| tree.join(rel))
                .ok_or("a refusal row names no file=")?;
            if e.path() != Some(want.as_path()) {
                return Err(format!(
                    "refusal names {:?}, want {}",
                    e.path(),
                    want.display()
                ));
            }
            println!("  {}: {e}", row.case);
            Ok(())
        }
    }
}

fn summary(probe: &HostProbe) -> Vec<String> {
    let a = &probe.admission;
    vec![
        format!("host={}/{}", a.host.memory_bytes, a.host.millicores),
        format!(
            "effective={}/{}",
            a.effective.memory_bytes, a.effective.millicores
        ),
        format!("budget={}/{}", a.budget.memory_bytes, a.budget.millicores),
        format!("available={}", a.mem_available_bytes),
        format!("mem-psi={}", a.mem_full_avg10.hundredths()),
        format!("cpu-psi={}", probe.reported.cpu_some_avg60.hundredths()),
        format!("cgroups={}", probe.cgroups.len()),
    ]
}

/// CPU pressure is report-only: saturating it changes the reported
/// reading and leaves everything admission can see identical.
fn cpu_report_only(dir: &Path, tree: &Path) -> Result<(), String> {
    let quiet = tree.join("quiet");
    let loud = tree.join("loud");
    copy_tree(&dir.join("base"), &quiet)?;
    copy_tree(&dir.join("base"), &loud)?;
    let psi = loud.join("proc/pressure/cpu");
    fs::write(
        &psi,
        "some avg10=100.00 avg60=100.00 avg300=100.00 total=1\nfull avg10=99.00 avg60=99.00 avg300=99.00 total=1\n",
    )
    .map_err(|e| format!("{}: {e}", psi.display()))?;
    let (a, _) = probe_in_fence(&quiet);
    let (b, _) = probe_in_fence(&loud);
    let (a, b) = (a.map_err(|e| e.to_string())?, b.map_err(|e| e.to_string())?);
    if a.admission != b.admission {
        return Err("CPU pressure changed an admission input".to_string());
    }
    if a.reported == b.reported || b.reported.cpu_some_avg60.hundredths() != 10_000 {
        return Err(format!(
            "the reported reading did not follow the file: {} vs {}",
            a.reported.cpu_some_avg60, b.reported.cpu_some_avg60
        ));
    }
    println!(
        "  cpu psi {} -> {}: admission inputs identical",
        a.reported.cpu_some_avg60, b.reported.cpu_some_avg60
    );
    Ok(())
}

/// One fenced round from a second process: the probe runs inside it
/// (fencestats records the round's label once), a refused probe still
/// costs exactly one round and runs no body.
fn once_per_round(dir: &Path, tree: &Path) -> Result<(), String> {
    let good = tree.join("good");
    let bad = tree.join("bad");
    copy_tree(&dir.join("base"), &good)?;
    copy_tree(&dir.join("base"), &bad)?;
    let meminfo = bad.join("proc/meminfo");
    fs::remove_file(&meminfo).map_err(|e| format!("{}: {e}", meminfo.display()))?;
    let mut lines = Vec::new();
    for (tree, want, bodies) in [
        (&good, "probed", "bodies=1"),
        (&bad, "err probe-unreadable", "bodies=0"),
    ] {
        let stats = tree.join("fencestats");
        let stats_s = stats.to_string_lossy().into_owned();
        let out = child(
            &["__probe", &tree.to_string_lossy()],
            &[("WEBPROBE_FENCESTATS", &stats_s)],
            None,
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !stdout.starts_with(want) || !stdout.trim_end().ends_with(bodies) {
            return Err(format!(
                "{}: got {stdout:?}, want {want} … {bodies}",
                tree.display()
            ));
        }
        let text = fs::read_to_string(&stats).map_err(|e| format!("{stats_s}: {e}"))?;
        let rounds: Vec<&str> = text.lines().collect();
        if rounds.len() != 1 || !rounds[0].ends_with("\tfixture-probe") {
            return Err(format!(
                "{stats_s}: expected one fixture-probe round, got {text:?}"
            ));
        }
        lines.push(rounds[0].to_string());
    }
    println!("  fencestats: {}", lines.join(" | "));
    Ok(())
}

/// The child side of [`once_per_round`].
pub(crate) fn child_probe(args: &[String]) -> std::process::ExitCode {
    let [tree] = args else {
        eprintln!("__probe <tree>");
        return std::process::ExitCode::from(crate::TOOL_FAILURE);
    };
    let tree = PathBuf::from(tree);
    let mut bodies = 0;
    let result =
        locate_shape(&tree.join("ledger").to_string_lossy(), "nested").and_then(|ledger| {
            ledger.fence_probed("fixture-probe", &roots(&tree), |_, _| {
                bodies += 1;
                Ok(())
            })
        });
    match result {
        Ok(()) => println!("probed bodies={bodies}"),
        Err(e) => println!("err {}: {e} bodies={bodies}", e.code()),
    }
    std::process::ExitCode::SUCCESS
}

/// The live host through the real roots, checked against a second
/// reading: `MemTotal` parsed here independently, the affinity mask
/// from `sched_getaffinity`, and the budget recomputed from the
/// reported effective totals.
fn live_host(tree: &Path) -> Result<(), String> {
    fs::create_dir_all(tree).map_err(|e| format!("{}: {e}", tree.display()))?;
    let ledger = locate_shape(&tree.join("ledger").to_string_lossy(), "nested")
        .map_err(|e| e.to_string())?;
    let probe = ledger
        .fence_probed("fixture-live", &Source::host(), |_, p| Ok(p.clone()))
        .map_err(|e| e.to_string())?;
    let a = &probe.admission;
    let mem_total = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("MemTotal:"))
                .and_then(|v| v.trim().strip_suffix(" kB"))
                .and_then(|v| v.trim().parse::<u64>().ok())
        })
        .ok_or("the independent MemTotal read failed")?;
    if a.host.memory_bytes != mem_total * 1024 {
        return Err(format!(
            "host memory {} != independent {}",
            a.host.memory_bytes,
            mem_total * 1024
        ));
    }
    let cpus = affinity_cpus()?;
    if a.host.millicores != cpus * 1000 {
        return Err(format!(
            "host millicores {} != {cpus} cpus",
            a.host.millicores
        ));
    }
    let tightest_mem = probe
        .cgroups
        .iter()
        .filter_map(|c| c.memory_max)
        .chain([a.host.memory_bytes])
        .min();
    let tightest_cpu = probe
        .cgroups
        .iter()
        .filter_map(|c| c.millicores_max)
        .chain([a.host.millicores])
        .min();
    if Some(a.effective.memory_bytes) != tightest_mem
        || Some(a.effective.millicores) != tightest_cpu
    {
        return Err("effective totals are not the tightest of host and cgroups".to_string());
    }
    let shares = probe.shares;
    if u128::from(a.budget.memory_bytes)
        != u128::from(a.effective.memory_bytes) * u128::from(shares.memory_percent) / 100
    {
        return Err(format!(
            "memory budget {} is not {}%",
            a.budget.memory_bytes, shares.memory_percent
        ));
    }
    if u128::from(a.budget.millicores)
        != u128::from(a.effective.millicores) * u128::from(shares.cpu_percent) / 100
    {
        return Err(format!(
            "cpu budget {} is not {}%",
            a.budget.millicores, shares.cpu_percent
        ));
    }
    let gib = |b: u64| format!("{}.{:02}", b >> 30, ((b % (1 << 30)) * 100) >> 30);
    let cores = |m: u64| format!("{}.{:03}", m / 1000, m % 1000);
    println!(
        "  live: host {} GiB / {} cores; effective {} GiB / {} cores; budget {} GiB ({} B) / {} cores; MemAvailable {} GiB; memory PSI full avg10 {}; CPU PSI some avg60 {} (report-only); {} cgroup(s): {}",
        gib(a.host.memory_bytes),
        cores(a.host.millicores),
        gib(a.effective.memory_bytes),
        cores(a.effective.millicores),
        gib(a.budget.memory_bytes),
        a.budget.memory_bytes,
        cores(a.budget.millicores),
        gib(a.mem_available_bytes),
        a.mem_full_avg10,
        probe.reported.cpu_some_avg60,
        probe.cgroups.len(),
        probe
            .cgroups
            .iter()
            .map(|c| format!(
                "{}[mem {} cpu {}]",
                c.path,
                c.memory_max.map_or("max".to_string(), |m| m.to_string()),
                c.millicores_max
                    .map_or("max".to_string(), |m| m.to_string())
            ))
            .collect::<Vec<_>>()
            .join(" ")
    );
    Ok(())
}

fn affinity_cpus() -> Result<u64, String> {
    // SAFETY: a zeroed cpu_set_t is a valid empty set, and the size
    // passed is its own.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    let rc =
        unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) };
    if rc != 0 {
        return Err(format!(
            "sched_getaffinity: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `set` was filled by the kernel above.
    Ok(unsafe { libc::CPU_COUNT(&set) } as u64)
}
