//! The admission fixtures: each row seeds a scratch ledger over a
//! synthetic `/proc` and cgroup tree, runs one round at a fixed clock
//! and compares every observable with hand-computed values.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use webprobe_lease::{
    Cause, Class, Decision, GrantRecord, Held, History, ProcRoots, RecordKind, Request, Round,
    Source, Ulid, UsageEntry,
};

use crate::probe_cases::copy_tree;
use crate::{Report, Scratch, euid, locate_shape};

const ADMIT: &str = "tests/fixtures/lease/admit";
const PROBE_BASE: &str = "tests/fixtures/lease/probe/base";

/// The seeded clock every round reads.
const NOW_MS: u64 = 1_800_000_000_000;
/// A grant's age when its row gives none: far past the settle window.
const DEFAULT_AGE_MS: u64 = 60_000;
/// The parent cgroup's `cpu.stat`, relative to the tree.
const CPU_STAT: &str = "cgroup/webprobe.slice/cpu.stat";

const INPUTS: &[&str] = &[
    "avail", "psi", "grant", "history", "cpustat", "req", "paused", "remove", "stray",
];
const OUTPUTS: &[&str] = &[
    "causes",
    "settle",
    "used",
    "paused-after",
    "cpu",
    "reaped",
    "display",
    "file",
];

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

pub(crate) fn run(report: &mut Report, scratch: &Scratch) {
    let dir = PathBuf::from(ADMIT);
    let rows = match manifest(&dir.join("expect.txt")) {
        Ok(rows) if !rows.is_empty() => rows,
        Ok(_) => {
            report.check("admit-manifest", Err("no rows: vacuous".to_string()));
            return;
        }
        Err(why) => {
            report.check("admit-manifest", Err(why));
            return;
        }
    };
    report.check("admit-census", census(&rows));
    let base = scratch.dir.join("admit");
    for row in &rows {
        let tree = base.join(&row.case);
        report.check(&format!("admit-{}", row.case), one(row, &tree));
    }
    match manifest(&dir.join("ewma.txt")) {
        Ok(rows) if !rows.is_empty() => {
            for row in &rows {
                report.check(&format!("ewma-{}", row.case), ewma(row));
            }
        }
        Ok(_) => report.check("ewma-manifest", Err("no rows: vacuous".to_string())),
        Err(why) => report.check("ewma-manifest", Err(why)),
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
            return Err(at(format!("{case} listed twice")));
        }
        rows.push(Row {
            case: case.to_string(),
            outcome: outcome.to_string(),
            pairs,
        });
    }
    Ok(rows)
}

/// Every key is known; every outcome of the closed set and every wait
/// cause is witnessed by at least one row; every wait row names its
/// causes and every refusal row its file.
fn census(rows: &[Row]) -> Result<(), String> {
    let mut problems = Vec::new();
    let mut outcomes = BTreeSet::new();
    let mut causes = BTreeSet::new();
    for row in rows {
        for (k, _) in &row.pairs {
            if !INPUTS.contains(&k.as_str()) && !OUTPUTS.contains(&k.as_str()) {
                problems.push(format!("{}: unknown key {k}", row.case));
            }
        }
        outcomes.insert(row.outcome.clone());
        match row.outcome.as_str() {
            "wait" => match row.get("causes") {
                Some(list) => causes.extend(list.split(',').map(str::to_string)),
                None => problems.push(format!("{}: a wait row names no causes=", row.case)),
            },
            "admit" | "request-will-not-fit" => {}
            _ if row.get("file").is_none() => {
                problems.push(format!("{}: a refusal row names no file=", row.case));
            }
            _ => {}
        }
    }
    for needed in ["admit", "wait", "request-will-not-fit"] {
        if !outcomes.contains(needed) {
            problems.push(format!("no {needed} row"));
        }
    }
    for cause in Cause::ALL {
        if !causes.contains(cause.code()) {
            problems.push(format!("no row witnesses cause {}", cause.code()));
        }
    }
    if problems.is_empty() {
        println!(
            "  admit census: {} rows, outcomes {}, all {} causes witnessed",
            rows.len(),
            outcomes.into_iter().collect::<Vec<_>>().join(","),
            Cause::ALL.len()
        );
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

fn num(row: &Row, word: &str) -> Result<u64, String> {
    word.parse()
        .map_err(|_| format!("{}: {word:?} is not a number", row.case))
}

/// `<mib>,<millicores>[,peak=<bytes>|,fallback=<current>:<inactive_file>|,gone]`
/// `[,obs-mem=<mib>][,obs-cpu=<mc>][,age=<ms>][,dead|,nolock]`
struct GrantSpec {
    mem_mib: u64,
    millicores: u64,
    peak_bytes: Option<u64>,
    /// A scope without `memory.peak`: `memory.current` and the
    /// `inactive_file` of `memory.stat`.
    fallback: Option<(u64, u64)>,
    /// A recorded scope whose directory does not exist.
    gone: bool,
    obs_mem_mib: Option<u64>,
    obs_cpu: Option<u64>,
    age_ms: u64,
    holder: Holder,
}

#[derive(PartialEq)]
enum Holder {
    Live,
    Dead,
    NoLock,
}

fn grant_spec(row: &Row, text: &str) -> Result<GrantSpec, String> {
    let mut parts = text.split(',');
    let (Some(mem), Some(cpu)) = (parts.next(), parts.next()) else {
        return Err(format!("{}: grant={text} needs <mib>,<mc>", row.case));
    };
    let mut spec = GrantSpec {
        mem_mib: num(row, mem)?,
        millicores: num(row, cpu)?,
        peak_bytes: None,
        fallback: None,
        gone: false,
        obs_mem_mib: None,
        obs_cpu: None,
        age_ms: DEFAULT_AGE_MS,
        holder: Holder::Live,
    };
    for part in parts {
        match part.split_once('=') {
            Some(("peak", v)) => spec.peak_bytes = Some(num(row, v)?),
            Some(("fallback", v)) => {
                let Some((current, inactive)) = v.split_once(':') else {
                    return Err(format!(
                        "{}: fallback={v} needs <current>:<inactive>",
                        row.case
                    ));
                };
                spec.fallback = Some((num(row, current)?, num(row, inactive)?));
            }
            None if part == "gone" => spec.gone = true,
            Some(("obs-mem", v)) => spec.obs_mem_mib = Some(num(row, v)?),
            Some(("obs-cpu", v)) => spec.obs_cpu = Some(num(row, v)?),
            Some(("age", v)) => spec.age_ms = num(row, v)?,
            None if part == "dead" => spec.holder = Holder::Dead,
            None if part == "nolock" => spec.holder = Holder::NoLock,
            _ => return Err(format!("{}: bad grant part {part:?}", row.case)),
        }
    }
    Ok(spec)
}

/// Builds the probe tree, seeds the ledger and returns the held locks,
/// which must outlive the round so the grants probe as live.
type Seeded = (webprobe_lease::Ledger, Vec<Held>, Vec<String>);

/// Replaces `@<n>` with the id of the row's n-th grant.
fn with_ids(text: &str, ids: &[String]) -> String {
    let mut out = text.to_string();
    for (n, id) in ids.iter().enumerate().rev() {
        out = out.replace(&format!("@{n}"), id);
    }
    out
}

fn seed(row: &Row, tree: &Path) -> Result<Seeded, String> {
    copy_tree(Path::new(PROBE_BASE), tree)?;
    let write = |rel: &str, text: &str| -> Result<(), String> {
        let path = tree.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
    };
    if let Some(kb) = row.get("avail") {
        let meminfo = tree.join("proc/meminfo");
        let text = fs::read_to_string(&meminfo).map_err(|e| e.to_string())?;
        let replaced: Vec<String> = text
            .lines()
            .map(|l| {
                if l.starts_with("MemAvailable:") {
                    format!("MemAvailable:    {kb} kB")
                } else {
                    l.to_string()
                }
            })
            .collect();
        write("proc/meminfo", &(replaced.join("\n") + "\n"))?;
    }
    if let Some(psi) = row.get("psi") {
        write(
            "proc/pressure/memory",
            &format!(
                "some avg10=0.00 avg60=0.00 avg300=0.00 total=1\nfull avg10={psi} avg60=0.00 avg300=0.00 total=1\n"
            ),
        )?;
    }
    write(
        CPU_STAT,
        &format!(
            "usage_usec {}\nuser_usec 0\nsystem_usec 0\n",
            row.get("cpustat").unwrap_or("1000000")
        ),
    )?;

    let ledger = locate_shape(&tree.join("ledger").to_string_lossy(), "nested")
        .map_err(|e| e.to_string())?;
    let history = match row.get("history") {
        // Fresh by default, so rows about other thresholds never warm up.
        None => Some(format!(
            "{{\"schemaVersion\":1,\"at_ms\":{NOW_MS},\"usage_usec\":1000000,\"ewma_millicores\":0}}\n"
        )),
        Some("empty") => None,
        Some("garbage") => Some("not json\n".to_string()),
        Some("truncated") => Some("{\"schemaVersion\":1,\"at_ms\":1".to_string()),
        Some(spec) => {
            let [age, usage, ewma] = spec.split(',').collect::<Vec<_>>()[..] else {
                return Err(format!("{}: history={spec}", row.case));
            };
            let at = match age.strip_prefix('-') {
                Some(ahead) => NOW_MS + num(row, ahead)?,
                None => NOW_MS - num(row, age)?,
            };
            let ewma = if ewma == "-" { "null" } else { ewma };
            Some(format!(
                "{{\"schemaVersion\":1,\"at_ms\":{at},\"usage_usec\":{usage},\"ewma_millicores\":{ewma}}}\n"
            ))
        }
    };
    if let Some(text) = history {
        write("ledger/usage-history", &text)?;
    }

    let mut held = Vec::new();
    let mut ids = Vec::new();
    for (n, text) in row.all("grant").enumerate() {
        let spec = grant_spec(row, text)?;
        let created = NOW_MS - spec.age_ms;
        let id = Ulid::from_parts(created, [n as u8 + 1; 10]).ok_or("a fixture ulid")?;
        ids.push(id.to_string());
        let scoped = spec.peak_bytes.is_some() || spec.fallback.is_some() || spec.gone;
        let cgroup = scoped.then(|| format!("/webprobe.slice/{id}.scope"));
        if let (Some(rel), Some(peak)) = (&cgroup, spec.peak_bytes) {
            write(&format!("cgroup{rel}/memory.peak"), &format!("{peak}\n"))?;
        }
        if let (Some(rel), Some((current, inactive))) = (&cgroup, spec.fallback) {
            write(
                &format!("cgroup{rel}/memory.current"),
                &format!("{current}\n"),
            )?;
            write(
                &format!("cgroup{rel}/memory.stat"),
                &format!("anon {current}\nactive_file 0\ninactive_file {inactive}\n"),
            )?;
        }
        let observed = spec.obs_mem_mib.is_some() || spec.obs_cpu.is_some();
        let record = GrantRecord {
            id,
            class: Class::Full,
            reservation_mem_mib: spec.mem_mib,
            reservation_millicores: spec.millicores,
            observed_mem_peak_mib: spec.obs_mem_mib,
            observed_cpu_millicores_smoothed: spec.obs_cpu,
            observed_source: observed.then(|| "fixture".to_string()),
            pid: std::process::id(),
            uid: euid(),
            label: format!("grant-{n}"),
            purpose: String::new(),
            max_duration_ms: 600_000,
            deadline_ms: created + 600_000,
            extended: false,
            session: false,
            cgroup_path: cgroup,
            artifact_root: "/nonexistent/run".to_string(),
            created_at_ms: created,
        };
        let lock = ledger
            .fence("fixture-seed", |f| {
                let lock = match spec.holder {
                    Holder::NoLock => None,
                    _ => Some(f.hold(RecordKind::Grant, &id.to_string())?),
                };
                f.store_grant(&record)?;
                Ok(lock)
            })
            .map_err(|e| e.to_string())?;
        if spec.holder == Holder::Live {
            held.extend(lock);
        }
    }
    if let Some(name) = row.get("stray") {
        write(&format!("ledger/grants/{name}"), "stray\n")?;
    }
    if let Some(rel) = row.get("remove") {
        let path = tree.join(with_ids(rel, &ids));
        fs::remove_file(&path).map_err(|e| format!("remove {}: {e}", path.display()))?;
    }
    Ok((ledger, held, ids))
}

fn one(row: &Row, tree: &Path) -> Result<(), String> {
    let (ledger, held, ids) = seed(row, tree)?;
    let req = row.get("req").ok_or("a row names no req=")?;
    let (mem, cpu) = req.split_once(',').ok_or("req=<mib>,<mc>")?;
    let request = Request::new(num(row, mem)?, num(row, cpu)?).ok_or("a zero request")?;
    let paused = row.get("paused") == Some("yes");
    let history_before = fs::read(tree.join("ledger/usage-history")).unwrap_or_default();
    let source = Source::Proc(ProcRoots::at(tree.join("proc"), tree.join("cgroup")));
    let result = ledger.admit_round(&source, &tree.join(CPU_STAT), request, paused, NOW_MS);
    drop(held);
    match result {
        Ok(round) => {
            let got = observed(&round);
            let outcome = got[0].1.clone();
            if outcome != row.outcome {
                return Err(format!("expected {}, got {}", row.outcome, render(&got)));
            }
            for (k, v) in &row.pairs {
                if INPUTS.contains(&k.as_str()) {
                    continue;
                }
                match got.iter().find(|(gk, _)| gk == k) {
                    Some((_, gv)) if gv == v => {}
                    Some((_, gv)) => return Err(format!("{k}: got {gv}, want {v}")),
                    None => return Err(format!("{k}: not observable for this outcome")),
                }
            }
            history_effect(tree, &round, &history_before)?;
            println!("  {}: {}", row.case, render(&got));
            Ok(())
        }
        Err(e) => {
            if e.code() != row.outcome {
                return Err(format!("expected {}, got {e}", row.outcome));
            }
            let want = tree.join(with_ids(row.get("file").ok_or("no file=")?, &ids));
            if e.path() != Some(want.as_path()) {
                return Err(format!(
                    "refusal names {:?}, want {}",
                    e.path(),
                    want.display()
                ));
            }
            let after = fs::read(tree.join("ledger/usage-history")).unwrap_or_default();
            if after != history_before {
                return Err("a refused round changed the CPU history".to_string());
            }
            println!("  {}: {e}", row.case);
            Ok(())
        }
    }
}

/// A fresh history is left byte-identical; an appended one gains
/// exactly the round's entry as its last line.
fn history_effect(tree: &Path, round: &Round, before: &[u8]) -> Result<(), String> {
    let after = fs::read(tree.join("ledger/usage-history")).map_err(|e| e.to_string())?;
    match round.history {
        History::Fresh(_) if after != before => Err("a fresh history was rewritten".to_string()),
        History::Appended(entry) => {
            let text = String::from_utf8_lossy(&after);
            let last = text.lines().last().unwrap_or("");
            let ewma = entry
                .ewma_millicores
                .map_or("null".to_string(), |e| e.to_string());
            let want = format!(
                "{{\"schemaVersion\":1,\"at_ms\":{},\"usage_usec\":{},\"ewma_millicores\":{ewma}}}",
                entry.at_ms, entry.usage_usec
            );
            if !after.starts_with(before) || last != want {
                return Err(format!("the history did not gain {want}: {text:?}"));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn observed(round: &Round) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut push = |k: &str, v: String| out.push((k.to_string(), v));
    let yes = |b: bool| if b { "yes" } else { "no" }.to_string();
    match &round.decision {
        Decision::Admit => push("outcome", "admit".to_string()),
        Decision::Refuse(r) => push("outcome", r.code().to_string()),
        Decision::Wait(w) => {
            push("outcome", "wait".to_string());
            push(
                "causes",
                w.causes
                    .iter()
                    .map(|c| c.code())
                    .collect::<Vec<_>>()
                    .join(","),
            );
            push(
                "used",
                format!("{}/{}", w.line.used.memory_bytes, w.line.used.millicores),
            );
            push("display", w.line.to_string().replace(' ', "_"));
            if let Some(ms) = w.settle_remaining_ms {
                push("settle", ms.to_string());
            }
        }
    }
    push("paused-after", yes(round.paused));
    push("reaped", round.reaped.to_string());
    let entry = |e: &UsageEntry| e.ewma_millicores.map_or("-".to_string(), |v| v.to_string());
    push(
        "cpu",
        match &round.history {
            History::Fresh(e) => format!("fresh:{}", entry(e)),
            History::Appended(e) => format!("appended:{}", entry(e)),
        },
    );
    out
}

fn render(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `ewma.txt`: `case <expected-ewma|-> prev=<at>,<usage>,<ewma|-> next=<at>,<usage>`.
fn ewma(row: &Row) -> Result<(), String> {
    let triple = |key: &str| -> Result<Vec<String>, String> {
        Ok(row
            .get(key)
            .ok_or(format!("no {key}="))?
            .split(',')
            .map(str::to_string)
            .collect())
    };
    let prev = triple("prev")?;
    let next = triple("next")?;
    let [at, usage, rate] = &prev[..] else {
        return Err("prev=<at>,<usage>,<ewma|->".to_string());
    };
    let [nat, nusage] = &next[..] else {
        return Err("next=<at>,<usage>".to_string());
    };
    let rate = match rate.as_str() {
        "-" => None,
        r => Some(num(row, r)?),
    };
    let start = UsageEntry::new(num(row, at)?, num(row, usage)?, rate);
    let got = start.next(num(row, nat)?, num(row, nusage)?);
    let shown = got
        .ewma_millicores
        .map_or("-".to_string(), |v| v.to_string());
    if shown != row.outcome || got.at_ms != num(row, nat)? || got.usage_usec != num(row, nusage)? {
        return Err(format!(
            "got {shown} at {} usage {}, want {}",
            got.at_ms, got.usage_usec, row.outcome
        ));
    }
    println!("  {}: {shown}", row.case);
    Ok(())
}
