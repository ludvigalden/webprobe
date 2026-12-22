//! The queue fixtures: the closed outcome space, backfill and the cap
//! K, FIFO and dead-waiter reclaim across processes, a timeout exiting
//! 4, events only on change, and the poll cadence.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};

use webprobe_lease::{
    BACKOFF_POLL_MS, BYPASS_CAP, Blocked, Cadence, Class, GrantRecord, HEAD_POLL_MS, Held,
    LeaseEvent, LeaseRequest, Ledger, Outcome, Probes, ProcRoots, Progress, QueueEvent, RecordKind,
    Request, SILENT_PROCEED, STABLE_POLLS, Source, Ulid, now_ms,
};

use crate::probe_cases::copy_tree;
use crate::{Report, Scratch, TOOL_FAILURE, euid, locate_shape};

const BACKFILL: &str = "tests/fixtures/lease/queue/backfill.txt";
const PROBE_BASE: &str = "tests/fixtures/lease/probe/base";
const CPU_STAT: &str = "cgroup/webprobe.slice/cpu.stat";

/// The fixed clock of every single-process case.
pub(crate) const NOW_MS: u64 = 1_800_000_000_000;
/// The age of every seeded grant: past the settle window.
const GRANT_AGE_MS: u64 = 60_000;

pub(crate) fn run(report: &mut Report, scratch: &Scratch) {
    let base = scratch.dir.join("queue");
    let tree = |name: &str| base.join(name);
    report.check("queue-outcome-space", outcome_space(&tree("outcomes")));
    report.check("queue-events-on-change", events_on_change(&tree("events")));
    report.check("queue-idle-whole-budget", idle_whole_budget(&tree("idle")));
    report.check("queue-cadence", cadence());
    report.check("queue-grant-release", grant_release(&tree("release")));
    match manifest(Path::new(BACKFILL)) {
        Ok(rows) if !rows.is_empty() => {
            report.check("queue-backfill-census", backfill_census(&rows));
            for row in &rows {
                let dir = tree(&format!("backfill-{}", row.case));
                report.check(&format!("queue-backfill-{}", row.case), backfill(row, &dir));
            }
        }
        Ok(_) => report.check("queue-backfill-manifest", Err("no rows: vacuous".into())),
        Err(why) => report.check("queue-backfill-manifest", Err(why)),
    }
    report.check("queue-dead-waiter-reclaimed", dead_waiter(&tree("dead")));
    report.check("queue-fifo-processes", fifo(&tree("fifo")));
    report.check("queue-timeout-exit-4", timeout_exit(&tree("timeout")));
}

/// A probe tree and a scratch ledger with a fresh CPU history at
/// `at_ms` whose smoothed rate is `parent_mc`.
pub(crate) fn setup(dir: &Path, at_ms: u64, parent_mc: u64) -> Result<(Ledger, Probes), String> {
    copy_tree(Path::new(PROBE_BASE), dir)?;
    write(
        dir,
        CPU_STAT,
        "usage_usec 1000000\nuser_usec 0\nsystem_usec 0\n",
    )?;
    let ledger =
        locate_shape(&dir.join("ledger").to_string_lossy(), "nested").map_err(|e| e.to_string())?;
    write(
        dir,
        "ledger/usage-history",
        &format!(
            "{{\"schemaVersion\":1,\"at_ms\":{at_ms},\"usage_usec\":1000000,\"ewma_millicores\":{parent_mc}}}\n"
        ),
    )?;
    Ok((ledger, probes(dir)))
}

fn probes(dir: &Path) -> Probes {
    Probes::new(
        Source::Proc(ProcRoots::at(dir.join("proc"), dir.join("cgroup"))),
        dir.join(CPU_STAT),
    )
}

fn write(dir: &Path, rel: &str, text: &str) -> Result<(), String> {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Seeds a live grant held by this process, created `GRANT_AGE_MS`
/// before `now` and ending `ends_in_ms` after it.
pub(crate) fn seed_grant(
    ledger: &Ledger,
    n: u8,
    mem_mib: u64,
    mc: u64,
    now: u64,
    ends_in_ms: u64,
) -> Result<Held, String> {
    let created = now - GRANT_AGE_MS;
    let id = Ulid::from_parts(created, [n; 10]).ok_or("a fixture ulid")?;
    let max = GRANT_AGE_MS + ends_in_ms;
    let record = GrantRecord {
        id,
        class: Class::Full,
        reservation_mem_mib: mem_mib,
        reservation_millicores: mc,
        observed_mem_peak_mib: None,
        observed_cpu_millicores_smoothed: None,
        observed_source: None,
        pid: std::process::id(),
        uid: euid(),
        label: format!("seed-{n}"),
        purpose: String::new(),
        max_duration_ms: max,
        deadline_ms: created + max,
        extended: false,
        session: false,
        cgroup_path: None,
        artifact_root: "/nonexistent/run".to_string(),
        created_at_ms: created,
    };
    ledger
        .fence("fixture-seed", |f| {
            let lock = f.hold(RecordKind::Grant, &id.to_string())?;
            f.store_grant(&record)?;
            Ok(lock)
        })
        .map_err(|e| e.to_string())
}

pub(crate) fn mint(ledger: &Ledger, at: u64, n: u8) -> Result<Ulid, String> {
    ledger
        .fence("fixture-mint", |f| f.mint_at(at, [n; 10]))
        .map_err(|e| e.to_string())
}

pub(crate) fn lease(id: Ulid, label: &str, mem: u64, mc: u64) -> Result<LeaseRequest, String> {
    let request = Request::new(mem, mc).ok_or("a zero request")?;
    Ok(LeaseRequest::new(
        id,
        Class::Full,
        request,
        label,
        "/nonexistent/run",
    ))
}

/// Renders an event as one line, for comparisons.
fn line(p: &Progress) -> String {
    match p {
        Progress::Queue(QueueEvent::Position {
            position,
            ahead_of,
            budget,
        }) => {
            let ahead: Vec<String> = ahead_of
                .iter()
                .map(|w| format!("{}/{}/{}", w.label, w.purpose, w.class.spelling()))
                .collect();
            format!(
                "queue position {position} ahead=[{}] budget={}",
                ahead.join(","),
                budget.map_or("-".to_string(), |b| b.to_string().replace(' ', "_"))
            )
        }
        Progress::Queue(QueueEvent::Backfilled { by, count }) => {
            format!("queue backfilled {by}:{count}")
        }
        Progress::Queue(QueueEvent::Granted { queued_ms, .. }) => {
            format!("queue granted {queued_ms}")
        }
        Progress::Queue(QueueEvent::Refused { code, .. }) => format!("queue refused {code}"),
        Progress::Queue(QueueEvent::Timeout { waited_ms }) => format!("queue timeout {waited_ms}"),
        Progress::Lease(LeaseEvent::Granted { .. }) => "lease granted".to_string(),
        Progress::Lease(LeaseEvent::Released { .. }) => "lease released".to_string(),
        Progress::Lease(LeaseEvent::Revoked { .. }) => "lease revoked".to_string(),
        _ => "unknown".to_string(),
    }
}

fn record_count(dir: &Path, sub: &str, suffix: &str) -> usize {
    fs::read_dir(dir.join("ledger").join(sub))
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().ends_with(suffix))
                .count()
        })
        .unwrap_or(usize::MAX)
}

/// Every reachable outcome of the one entry point is one of the four,
/// each with its events; only a grant proceeds, and the silent-proceed
/// denylist is empty.
fn outcome_space(dir: &Path) -> Result<(), String> {
    if !SILENT_PROCEED.is_empty() {
        return Err(format!("the silent-proceed denylist is {SILENT_PROCEED:?}"));
    }
    let mut seen: Vec<&'static str> = Vec::new();
    let mut cases: Vec<String> = Vec::new();
    let mut expect = |name: &str,
                      outcome: &Outcome<'_>,
                      want: &str,
                      events: &[String],
                      want_events: &[&str]|
     -> Result<(), String> {
        if outcome.kind() != want {
            return Err(format!("{name}: got {}, want {want}", outcome.kind()));
        }
        if outcome.proceeds() != (want == "granted") {
            return Err(format!("{name}: {want} proceeds={}", outcome.proceeds()));
        }
        if events != want_events {
            return Err(format!("{name}: events {events:?}, want {want_events:?}"));
        }
        if !seen.contains(&outcome.kind()) {
            seen.push(outcome.kind());
        }
        cases.push(format!("{name}={want}"));
        Ok(())
    };

    // Granted: an empty ledger, a request well inside the budget.
    {
        let d = dir.join("granted");
        let (ledger, probes) = setup(&d, NOW_MS, 0)?;
        let id = mint(&ledger, NOW_MS, 1)?;
        let mut ev = Vec::new();
        let out = ledger.request(lease(id, "a", 100, 100)?, probes, NOW_MS, &mut |p| {
            ev.push(line(p))
        });
        expect(
            "granted",
            &out,
            "granted",
            &ev,
            &["queue granted 0", "lease granted"],
        )?;
        let Outcome::Granted(g) = out else {
            return Err("granted: no grant".into());
        };
        if g.id() != id || record_count(&d, "grants", ".json") != 1 {
            return Err("granted: the grant record is not the request's".into());
        }
        if record_count(&d, "tickets", ".json") != 0 {
            return Err("granted: the ticket record outlived the grant".into());
        }
    }
    // Queued: a seeded grant fills the memory budget.
    {
        let d = dir.join("queued");
        let (ledger, probes) = setup(&d, NOW_MS, 0)?;
        let _held = seed_grant(&ledger, 9, 3000, 1000, NOW_MS, 100_000)?;
        let id = mint(&ledger, NOW_MS, 1)?;
        let mut ev = Vec::new();
        let out = ledger.request(lease(id, "a", 200, 100)?, probes, NOW_MS, &mut |p| {
            ev.push(line(p))
        });
        expect(
            "queued",
            &out,
            "queued",
            &ev,
            &["queue position 1 ahead=[] budget=mem_96%_cpu_32%_psi-mem_0.35%"],
        )?;
        let Outcome::Queued(t) = out else {
            return Err("queued: no ticket".into());
        };
        if record_count(&d, "grants", ".json") != 1 || record_count(&d, "tickets", ".json") != 1 {
            return Err("queued: expected one seeded grant and one ticket".into());
        }
        drop(t);
        if record_count(&d, "tickets", ".json") != 0 {
            return Err("queued: dropping the ticket left its record".into());
        }
    }
    // Refused by capacity: the reservation alone exceeds the budget.
    {
        let d = dir.join("refused-capacity");
        let (ledger, probes) = setup(&d, NOW_MS, 0)?;
        let id = mint(&ledger, NOW_MS, 1)?;
        let mut ev = Vec::new();
        let out = ledger.request(lease(id, "a", 3126, 100)?, probes, NOW_MS, &mut |p| {
            ev.push(line(p))
        });
        expect(
            "refused-capacity",
            &out,
            "refused",
            &ev,
            &["queue refused request-will-not-fit"],
        )?;
        no_records(&d, "refused-capacity")?;
    }
    // Refused by the ledger: an id the ledger never issued.
    {
        let d = dir.join("refused-ledger");
        let (ledger, probes) = setup(&d, NOW_MS, 0)?;
        let id = Ulid::from_parts(NOW_MS, [7; 10]).ok_or("a ulid")?;
        let mut ev = Vec::new();
        let out = ledger.request(lease(id, "a", 100, 100)?, probes, NOW_MS, &mut |p| {
            ev.push(line(p))
        });
        expect(
            "refused-ledger",
            &out,
            "refused",
            &ev,
            &["queue refused ledger-id-not-issued"],
        )?;
        no_records(&d, "refused-ledger")?;
    }
    // Refused before anything is written: a label peers cannot show.
    {
        let d = dir.join("refused-request");
        let (ledger, probes) = setup(&d, NOW_MS, 0)?;
        let id = mint(&ledger, NOW_MS, 1)?;
        let mut ev = Vec::new();
        let out = ledger.request(
            lease(id, "a\u{1b}[2J", 100, 100)?,
            probes,
            NOW_MS,
            &mut |p| ev.push(line(p)),
        );
        expect(
            "refused-request",
            &out,
            "refused",
            &ev,
            &["queue refused lease-request-invalid"],
        )?;
        no_records(&d, "refused-request")?;
    }
    // Refused by an unreadable probe: never read as zero use.
    {
        let d = dir.join("refused-probe");
        let (ledger, probes) = setup(&d, NOW_MS, 0)?;
        fs::remove_file(d.join("proc/meminfo")).map_err(|e| e.to_string())?;
        let id = mint(&ledger, NOW_MS, 1)?;
        let mut ev = Vec::new();
        let out = ledger.request(lease(id, "a", 100, 100)?, probes, NOW_MS, &mut |p| {
            ev.push(line(p))
        });
        expect(
            "refused-probe",
            &out,
            "refused",
            &ev,
            &["queue refused probe-unreadable"],
        )?;
        no_records(&d, "refused-probe")?;
    }
    // Timeout: queued, then a round past the wait timeout. A request
    // that would now be admitted still times out once past its bound.
    {
        let d = dir.join("timeout");
        let (ledger, probes) = setup(&d, NOW_MS, 0)?;
        let held = seed_grant(&ledger, 9, 3000, 1000, NOW_MS, 100_000)?;
        let id = mint(&ledger, NOW_MS, 1)?;
        let req = lease(id, "a", 200, 100)?.with_wait_timeout_ms(5_000);
        let mut ev = Vec::new();
        let out = ledger.request(req, probes, NOW_MS, &mut |p| ev.push(line(p)));
        let Outcome::Queued(t) = out else {
            return Err(format!("timeout: first round was {}", out.kind()));
        };
        let at_bound = t.round(NOW_MS + 4_999, &mut |p| ev.push(line(p)));
        let Outcome::Queued(t) = at_bound else {
            return Err(format!("timeout: before the bound was {}", at_bound.kind()));
        };
        drop(held);
        let mut ev = Vec::new();
        let out = t.round(NOW_MS + 5_001, &mut |p| ev.push(line(p)));
        expect("timeout", &out, "timeout", &ev, &["queue timeout 5001"])?;
        if let Outcome::Timeout(t) = &out
            && (t.waited_ms != 5_001 || t.wait_timeout_ms != 5_000 || t.code() != "lease-timeout")
        {
            return Err(format!("timeout: {t:?}"));
        }
        no_records(&d, "timeout")?;
    }
    for kind in ["granted", "queued", "refused", "timeout"] {
        if !seen.contains(&kind) {
            return Err(format!("no case reached {kind}"));
        }
    }
    if seen.len() != 4 {
        return Err(format!("outcomes outside the closed set: {seen:?}"));
    }
    println!(
        "  outcome space: {}; silent-proceed denylist empty",
        cases.join(" ")
    );
    Ok(())
}

fn no_records(d: &Path, name: &str) -> Result<(), String> {
    let t = record_count(d, "tickets", ".json");
    let g = record_count(d, "grants", ".json");
    if t != 0 || (g != 0 && name != "timeout") {
        return Err(format!(
            "{name}: {t} ticket(s) and {g} grant(s) left behind"
        ));
    }
    Ok(())
}

/// Rounds that change nothing emit nothing; a change emits once.
fn events_on_change(dir: &Path) -> Result<(), String> {
    let (ledger, probes) = setup(dir, NOW_MS, 0)?;
    let _held = seed_grant(&ledger, 9, 3000, 1000, NOW_MS, 100_000)?;
    let first = mint(&ledger, NOW_MS, 1)?;
    let second = mint(&ledger, NOW_MS, 2)?;
    let mut ev = Vec::new();
    let a = ledger.request(
        lease(first, "first", 200, 100)?.with_purpose("smoke"),
        probes.clone(),
        NOW_MS,
        &mut |p| ev.push(line(p)),
    );
    let Outcome::Queued(a) = a else {
        return Err(format!("first: {}", a.kind()));
    };
    let b = ledger.request(
        lease(second, "second", 200, 100)?,
        probes,
        NOW_MS,
        &mut |p| ev.push(line(p)),
    );
    let Outcome::Queued(mut b) = b else {
        return Err(format!("second: {}", b.kind()));
    };
    for n in 1..=3 {
        b = match b.round(NOW_MS + n * 250, &mut |p| ev.push(line(p))) {
            Outcome::Queued(t) => t,
            other => return Err(format!("second round {n}: {}", other.kind())),
        };
    }
    drop(a);
    let b = b.round(NOW_MS + 1_000, &mut |p| ev.push(line(p)));
    let Outcome::Queued(b) = b else {
        return Err(format!("second after the first left: {}", b.kind()));
    };
    let want = [
        "queue position 1 ahead=[] budget=mem_96%_cpu_32%_psi-mem_0.35%",
        "queue position 2 ahead=[first/smoke/full] budget=mem_96%_cpu_32%_psi-mem_0.35%",
        "queue position 1 ahead=[] budget=mem_96%_cpu_32%_psi-mem_0.35%",
    ];
    if ev != want {
        return Err(format!("events {ev:?}, want {want:?}"));
    }
    if b.status().map(|s| s.position) != Some(1) {
        return Err("the status does not show position 1".into());
    }
    Ok(())
}

/// On an idle host whose last reading was busy, a request for the whole
/// CPU budget is granted: the rate its own rounds sample reaches 0.
fn idle_whole_budget(dir: &Path) -> Result<(), String> {
    let (ledger, probes) = setup(dir, NOW_MS, 3200)?;
    let id = mint(&ledger, NOW_MS, 1)?;
    let mut ticket =
        match ledger.request(lease(id, "whole", 200, 3200)?, probes, NOW_MS, &mut |_| {}) {
            Outcome::Queued(ticket) => ticket,
            other => return Err(format!("first round: {}", other.kind())),
        };
    for n in 1..=30 {
        ticket = match ticket.round(NOW_MS + n * (BACKOFF_POLL_MS + 1), &mut |_| {}) {
            Outcome::Queued(ticket) => ticket,
            Outcome::Granted(_) => return Ok(()),
            other => return Err(format!("round {n}: {}", other.kind())),
        };
    }
    Err("still queued after 30 rounds of an idle counter".into())
}

/// 250 ms while anything changes, 2 s after 8 unchanged rounds, back
/// to 250 ms on the next change.
fn cadence() -> Result<(), String> {
    let mut c = Cadence::new();
    let mut got = vec![c.delay_after(true)];
    for _ in 0..STABLE_POLLS {
        got.push(c.delay_after(false));
    }
    got.push(c.delay_after(false));
    got.push(c.delay_after(true));
    let mut want = vec![250u64];
    want.extend([250; 7]);
    want.extend([2_000, 2_000, 250]);
    if (HEAD_POLL_MS, BACKOFF_POLL_MS, STABLE_POLLS) != (250, 2_000, 8) {
        return Err("the cadence constants moved".into());
    }
    if webprobe_lease::HOLDER_POLL_MS != 1_000 {
        return Err("the holder cadence moved".into());
    }
    if got != want {
        return Err(format!("delays {got:?}, want {want:?}"));
    }
    Ok(())
}

/// A held grant keeps its record and advances the CPU history; release
/// deletes the record and keeps the lock file; a grant whose record is
/// gone reports revoked.
fn grant_release(dir: &Path) -> Result<(), String> {
    let (ledger, probes) = setup(dir, NOW_MS, 0)?;
    let id = mint(&ledger, NOW_MS, 1)?;
    let mut ev = Vec::new();
    let out = ledger.request(
        lease(id, "a", 100, 100)?,
        probes.clone(),
        NOW_MS,
        &mut |p| ev.push(line(p)),
    );
    let Outcome::Granted(mut g) = out else {
        return Err(format!("first request: {}", out.kind()));
    };
    let history = dir.join("ledger/usage-history");
    let before = fs::read_to_string(&history).map_err(|e| e.to_string())?;
    let standing = g
        .keep(NOW_MS + 1_000, &mut |p| ev.push(line(p)))
        .map_err(|e| e.to_string())?;
    let after = fs::read_to_string(&history).map_err(|e| e.to_string())?;
    if standing != webprobe_lease::Standing::Held
        || after.lines().count() != before.lines().count() + 1
    {
        return Err(format!("keep: {standing:?}, history {after:?}"));
    }
    g.release(&mut |p| ev.push(line(p)))
        .map_err(|e| e.to_string())?;
    let lock = dir.join(format!("ledger/grants/{id}.lock"));
    if record_count(dir, "grants", ".json") != 0 || !lock.exists() {
        return Err("release left the record or removed the lock".into());
    }
    // A second grant whose record vanishes is revoked.
    let id2 = mint(&ledger, NOW_MS + 5_000, 2)?;
    let out = ledger.request(
        lease(id2, "b", 100, 100)?,
        probes,
        NOW_MS + 5_000,
        &mut |p| ev.push(line(p)),
    );
    let Outcome::Granted(mut g) = out else {
        return Err(format!("second request: {}", out.kind()));
    };
    fs::remove_file(dir.join(format!("ledger/grants/{id2}.json"))).map_err(|e| e.to_string())?;
    let standing = g
        .keep(NOW_MS + 6_000, &mut |p| ev.push(line(p)))
        .map_err(|e| e.to_string())?;
    if standing != webprobe_lease::Standing::Revoked {
        return Err(format!("a vanished record kept {standing:?}"));
    }
    drop(g);
    let want = [
        "queue granted 0",
        "lease granted",
        "lease released",
        "queue granted 0",
        "lease granted",
        "lease revoked",
    ];
    if ev != want {
        return Err(format!("events {ev:?}, want {want:?}"));
    }
    Ok(())
}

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
    for (n, raw) in text.lines().enumerate() {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let at = |why: String| format!("{}:{}: {why}", path.display(), n + 1);
        let mut words = l.split_whitespace();
        let (Some(case), Some(outcome)) = (words.next(), words.next()) else {
            return Err(at("expected `case outcome …`".into()));
        };
        let mut pairs = Vec::new();
        for word in words {
            let (k, v) = word
                .split_once('=')
                .ok_or_else(|| at(format!("bad pair {word:?}")))?;
            if ![
                "grant",
                "head",
                "cand",
                "bypassed",
                "parent",
                "blocked",
                "bypassed-after",
                "head-event",
            ]
            .contains(&k)
            {
                return Err(at(format!("unknown key {k}")));
            }
            pairs.push((k.to_string(), v.to_string()));
        }
        if rows.iter().any(|r| r.case == case) {
            return Err(at(format!("{case} listed twice")));
        }
        rows.push(Row {
            case: case.into(),
            outcome: outcome.into(),
            pairs,
        });
    }
    Ok(rows)
}

/// Both outcomes, every blocking reason a fitting candidate can meet,
/// and every bypass count from 0 to K are witnessed.
fn backfill_census(rows: &[Row]) -> Result<(), String> {
    let mut problems = Vec::new();
    for want in ["granted", "queued"] {
        if !rows.iter().any(|r| r.outcome == want) {
            problems.push(format!("no {want} row"));
        }
    }
    for code in ["head-first", "bypass-cap"] {
        if !rows.iter().any(|r| r.get("blocked") == Some(code)) {
            problems.push(format!("no row blocked by {code}"));
        }
    }
    for k in 0..=BYPASS_CAP {
        if !rows
            .iter()
            .any(|r| r.get("bypassed") == Some(&k.to_string()))
        {
            problems.push(format!("no row seeds bypassed={k}"));
        }
    }
    if problems.is_empty() {
        println!("  backfill census: {} rows, K = {BYPASS_CAP}", rows.len());
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

fn pair(row: &Row, text: &str, n: usize) -> Result<Vec<u64>, String> {
    let parts: Result<Vec<u64>, _> = text.split(',').map(str::parse).collect();
    match parts {
        Ok(v) if v.len() == n => Ok(v),
        _ => Err(format!("{}: {text:?} is not {n} numbers", row.case)),
    }
}

fn backfill(row: &Row, dir: &Path) -> Result<(), String> {
    let parent: u64 = row
        .get("parent")
        .unwrap_or("0")
        .parse()
        .map_err(|_| "parent=")?;
    let (ledger, probes) = setup(dir, NOW_MS, parent)?;
    let mut held = Vec::new();
    for (n, g) in row.all("grant").enumerate() {
        let v = pair(row, g, 3)?;
        held.push(seed_grant(
            &ledger,
            0x40 + n as u8,
            v[0],
            v[1],
            NOW_MS,
            v[2],
        )?);
    }
    let h = pair(row, row.get("head").ok_or("no head=")?, 2)?;
    let c = pair(row, row.get("cand").ok_or("no cand=")?, 3)?;
    let head_id = mint(&ledger, NOW_MS, 1)?;
    let cand_id = mint(&ledger, NOW_MS, 2)?;
    let mut head_ev = Vec::new();
    let head = ledger.request(
        lease(head_id, "head", h[0], h[1])?,
        probes.clone(),
        NOW_MS,
        &mut |p| head_ev.push(line(p)),
    );
    let Outcome::Queued(head) = head else {
        return Err(format!("the head was {}, not queued", head.kind()));
    };
    if let Some(k) = row.get("bypassed") {
        let k: u64 = k.parse().map_err(|_| "bypassed=")?;
        let state = if k == 0 {
            format!(
                "\"next\":3,\"head\":{},\"bypassed\":0,\"bypassed_by\":null",
                head.number()
            )
            .replace(&format!("\"head\":{}", head.number()), "\"head\":null")
        } else {
            format!(
                "\"next\":3,\"head\":{},\"bypassed\":{k},\"bypassed_by\":\"seed\"",
                head.number()
            )
        };
        write(
            dir,
            "ledger/next-ticket",
            &format!("{{\"schemaVersion\":1,{state}}}\n"),
        )?;
    }
    let mut cand_ev = Vec::new();
    let cand = LeaseRequest::new(
        cand_id,
        Class::Light,
        Request::new(c[0], c[1]).ok_or("a zero candidate")?,
        "cand",
        "/nonexistent/run",
    )
    .with_max_duration_ms(c[2]);
    let out = ledger.request(cand, probes, NOW_MS, &mut |p| cand_ev.push(line(p)));
    if out.kind() != row.outcome {
        return Err(format!(
            "candidate {}, want {} ({cand_ev:?})",
            out.kind(),
            row.outcome
        ));
    }
    if let (Outcome::Queued(t), Some(want)) = (&out, row.get("blocked")) {
        let got = t
            .status()
            .map(|s| s.blocked.codes().join(","))
            .unwrap_or_default();
        if got != want {
            return Err(format!("blocked {got}, want {want}"));
        }
        if want != "head-first"
            && want != "bypass-cap"
            && !matches!(t.status().map(|s| &s.blocked), Some(Blocked::Admission(_)))
        {
            return Err("an admission block was not reported as one".into());
        }
    }
    let state = fs::read_to_string(dir.join("ledger/next-ticket")).map_err(|e| e.to_string())?;
    let bypassed = state
        .split("\"bypassed\":")
        .nth(1)
        .and_then(|r| r.split(',').next())
        .unwrap_or("?")
        .to_string();
    if let Some(want) = row.get("bypassed-after")
        && bypassed != want
    {
        return Err(format!(
            "bypassed-after {bypassed}, want {want} ({state:?})"
        ));
    }
    drop(out);
    let before = head_ev.len();
    let head = head.round(NOW_MS + 1, &mut |p| head_ev.push(line(p)));
    let backfilled: Vec<&String> = head_ev[before..]
        .iter()
        .filter(|e| e.starts_with("queue backfilled"))
        .collect();
    let got = match backfilled[..] {
        [] => "none".to_string(),
        [one] => one.trim_start_matches("queue backfilled ").to_string(),
        _ => return Err(format!("several backfilled events: {backfilled:?}")),
    };
    if let Some(want) = row.get("head-event")
        && got != want
    {
        return Err(format!("head-event {got}, want {want}"));
    }
    drop(head);
    drop(held);
    println!(
        "  {}: {} bypassed-after={bypassed} head-event={got}",
        row.case, row.outcome
    );
    Ok(())
}

/// A queued waiter in a second process, returned once it has said
/// `QUEUED <ticket>`.
fn spawn_waiter(
    dir: &Path,
    label: &str,
    mem: u64,
    mode: &str,
    log: &Path,
) -> Result<(Child, u64), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut proc = Command::new(exe)
        .args([
            "__queue",
            &dir.to_string_lossy(),
            label,
            &mem.to_string(),
            "60000",
            mode,
            &log.to_string_lossy(),
        ])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| e.to_string())?;
    let stdout = proc.stdout.take().ok_or("no child stdout")?;
    let mut reader = BufReader::new(stdout);
    let mut said = String::new();
    reader.read_line(&mut said).map_err(|e| e.to_string())?;
    let Some(n) = said
        .trim()
        .strip_prefix("QUEUED ")
        .and_then(|n| n.parse().ok())
    else {
        let _ = proc.kill();
        let _ = proc.wait();
        return Err(format!("{label} said {said:?}"));
    };
    // Keep the pipe drained into nowhere: the child prints once more.
    std::thread::spawn(move || {
        let mut rest = String::new();
        let _ = std::io::Read::read_to_string(&mut reader, &mut rest);
    });
    Ok((proc, n))
}

/// A SIGKILLed waiter's ticket is reclaimed by the next round, its lock
/// file kept; a live waiter ahead stays ahead.
fn dead_waiter(dir: &Path) -> Result<(), String> {
    let now = now_ms().map_err(|e| e.to_string())?;
    let (ledger, probes) = setup(dir, now, 0)?;
    let _held = seed_grant(&ledger, 9, 3000, 1000, now, 600_000)?;
    let log = dir.join("granted.log");
    let (live, live_n) = spawn_waiter(dir, "alive", 200, "hold", &log)?;
    let (dead, dead_n) = spawn_waiter(dir, "doomed", 200, "hold", &log)?;
    let pid = dead.id() as libc::pid_t;
    // SAFETY: the pid is our own unreaped child.
    if unsafe { libc::kill(pid, libc::SIGKILL) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let mut dead = dead;
    let _ = dead.wait();
    let record = dir.join(format!("ledger/tickets/{dead_n}.json"));
    let lock = dir.join(format!("ledger/tickets/{dead_n}.lock"));
    if !record.exists() {
        return Err("the killed waiter's ticket vanished before any round".into());
    }
    let id = ledger.mint().map_err(|e| e.to_string())?;
    let mut ev = Vec::new();
    let out = ledger.request(
        lease(id, "probe", 200, 100)?,
        probes,
        now_ms().map_err(|e| e.to_string())?,
        &mut |p| ev.push(line(p)),
    );
    let Outcome::Queued(t) = out else {
        return Err(format!("the prober was {}", out.kind()));
    };
    let status = t.status().cloned().ok_or("no status")?;
    let ahead: Vec<&str> = status.ahead_of.iter().map(|w| w.label.as_str()).collect();
    let result = if record.exists() {
        Err("the dead waiter's ticket was not reclaimed".to_string())
    } else if !lock.exists() {
        Err("reclaim removed the lock file".to_string())
    } else if status.position != 2 || ahead != ["alive"] {
        Err(format!("position {} ahead {ahead:?}", status.position))
    } else if live_n >= dead_n {
        Err(format!("tickets out of order: {live_n} {dead_n}"))
    } else {
        Ok(())
    };
    drop(t);
    let mut live = live;
    drop(live.stdin.take());
    let _ = live.wait();
    result
}

/// Three waiters in three processes are granted in ticket order once
/// the blocking grant goes; each holds briefly, one at a time.
fn fifo(dir: &Path) -> Result<(), String> {
    let now = now_ms().map_err(|e| e.to_string())?;
    let (ledger, _) = setup(dir, now, 0)?;
    let blocker = seed_grant(&ledger, 9, 3000, 1000, now, 600_000)?;
    let log = dir.join("granted.log");
    fs::write(&log, "").map_err(|e| e.to_string())?;
    let mut kids = Vec::new();
    for label in ["one", "two", "three"] {
        kids.push(spawn_waiter(dir, label, 2000, "wait", &log)?);
    }
    let numbers: Vec<u64> = kids.iter().map(|(_, n)| *n).collect();
    if !numbers.windows(2).all(|w| w[0] < w[1]) {
        return Err(format!("tickets not ascending: {numbers:?}"));
    }
    // The blocker leaves the ledger as a dead holder would: the next
    // waiter round revokes it.
    drop(blocker);
    let mut codes = Vec::new();
    for (mut kid, _) in kids {
        drop(kid.stdin.take());
        let status = kid.wait().map_err(|e| e.to_string())?;
        codes.push(status.code());
    }
    let order = fs::read_to_string(&log).map_err(|e| e.to_string())?;
    let order: Vec<&str> = order.lines().collect();
    if codes != [Some(0), Some(0), Some(0)] {
        return Err(format!("waiter exits {codes:?}, order {order:?}"));
    }
    if order != ["one", "two", "three"] {
        return Err(format!("grant order {order:?}"));
    }
    println!("  fifo: tickets {numbers:?} granted as {order:?}");
    Ok(())
}

/// A waiter in a real process whose wait expires ends `lease-timeout`
/// and exits with that code's exit class from the report table: 4.
fn timeout_exit(dir: &Path) -> Result<(), String> {
    let now = now_ms().map_err(|e| e.to_string())?;
    let (ledger, _) = setup(dir, now, 0)?;
    let _held = seed_grant(&ledger, 9, 3000, 1000, now, 600_000)?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let started = std::time::Instant::now();
    let out = Command::new(exe)
        .args([
            "__queue",
            &dir.to_string_lossy(),
            "late",
            "200",
            "700",
            "wait",
            "/dev/null",
        ])
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    let took = started.elapsed().as_millis();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let last = stdout.lines().last().unwrap_or("");
    if out.status.code() != Some(4) || !last.starts_with("OUTCOME timeout lease-timeout") {
        return Err(format!("exit {:?}, said {stdout:?}", out.status.code()));
    }
    if took < 700 {
        return Err(format!(
            "timed out after {took} ms, before the 700 ms bound"
        ));
    }
    if record_count(dir, "tickets", ".json") != 0 {
        return Err("the timed-out ticket was left behind".into());
    }
    println!("  timeout: exit 4 after {took} ms ({last})");
    Ok(())
}

/// `__queue <tree> <label> <mem-mib> <wait-timeout-ms> <hold|wait> <log>`:
/// requests through the real clock. `hold` prints `QUEUED <ticket>` and
/// keeps the ticket until stdin closes. `wait` prints `QUEUED <ticket>`,
/// waits; when granted it appends its label to the log, holds 200 ms
/// and releases. It ends `OUTCOME <kind> <code>` and exits with the
/// report table's exit for that code, 0 when granted.
pub(crate) fn child_queue(args: &[String]) -> ExitCode {
    let [tree, label, mem, timeout, mode, log] = args else {
        eprintln!("__queue <tree> <label> <mem-mib> <wait-timeout-ms> <hold|wait> <log>");
        return ExitCode::from(TOOL_FAILURE);
    };
    let (Ok(mem), Ok(timeout)) = (mem.parse::<u64>(), timeout.parse::<u64>()) else {
        return ExitCode::from(TOOL_FAILURE);
    };
    let tree = PathBuf::from(tree);
    let ledger = match locate_shape(&tree.join("ledger").to_string_lossy(), "nested") {
        Ok(l) => l,
        Err(e) => return finish("refused", e.code()),
    };
    let id = match ledger.mint() {
        Ok(id) => id,
        Err(e) => return finish("refused", e.code()),
    };
    let Some(request) = Request::new(mem, 100) else {
        return ExitCode::from(TOOL_FAILURE);
    };
    let req = LeaseRequest::new(id, Class::Full, request, label.as_str(), "/nonexistent/run")
        .with_wait_timeout_ms(timeout);
    let now = match now_ms() {
        Ok(n) => n,
        Err(e) => return finish("refused", e.code()),
    };
    let mut sink = |_: &Progress| {};
    let out = ledger.request(req, probes(&tree), now, &mut sink);
    let out = match out {
        Outcome::Queued(t) => {
            println!("QUEUED {}", t.number());
            let _ = std::io::stdout().flush();
            if mode == "hold" {
                let mut rest = Vec::new();
                let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut rest);
                return finish("queued", "-");
            }
            t.wait(&mut sink)
        }
        other => other,
    };
    match out {
        Outcome::Granted(g) => {
            if let Ok(mut f) = fs::OpenOptions::new().append(true).open(log) {
                let _ = writeln!(f, "{label}");
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
            match g.release(&mut sink) {
                Ok(_) => finish("granted", "-"),
                Err(e) => finish("refused", e.code()),
            }
        }
        Outcome::Refused(r) => finish("refused", r.code()),
        Outcome::Timeout(t) => finish("timeout", t.code()),
        Outcome::Queued(_) => finish("queued", "-"),
    }
}

/// Prints the outcome line and exits with the code's exit class.
fn finish(kind: &str, code: &str) -> ExitCode {
    println!("OUTCOME {kind} {code}");
    if kind == "granted" || kind == "queued" {
        return ExitCode::SUCCESS;
    }
    match webprobe_report::Code::ALL
        .iter()
        .find(|c| c.spelling() == code)
    {
        Some(c) => ExitCode::from(c.class().code()),
        None => ExitCode::from(TOOL_FAILURE),
    }
}
