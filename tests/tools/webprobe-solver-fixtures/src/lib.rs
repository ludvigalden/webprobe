//! The challenge solver suite. The pass is the product's own, run over
//! a scripted page with a stub of the vendor's API on loopback: no
//! browser, no network, and the paid service is never reached.

mod binary;
mod site;
pub mod stub;

use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use webprobe_solver::{Client, Kind, Later, Solver, SolverLaunch, Stop};

use site::{FakePage, Fault};

/// The key every case hands the stub: a made-up one, as a real key
/// would be a secret no test may hold.
const STUB_KEY: &str = "STUBkeyNotARealOne000000000";

/// One case's verdict: its problems, empty when it passed.
type Problems = Vec<String>;

/// One case: its name and what it checks against the built binary.
type Case = (&'static str, fn(&std::path::Path) -> Problems);

#[derive(Parser)]
#[command(
    name = "webprobe-solver-fixtures",
    about = "Run the challenge solver fixture suite",
    long_about = "Run the challenge solver fixture suite: the ledger's limits (the per-process \
        ceiling, the per-target limit, a challenge that returns after a successful solve, the \
        error text), the pass over a scripted page, and the command line's flags against a \
        built webprobe binary. The vendor's API is a stub on loopback; no case reaches the \
        paid service. The run exits 1 on any failed case and on an empty selection, and 2 \
        when the suite cannot run."
)]
struct Cli {
    /// The webprobe binary the flag cases exercise
    #[arg(long, value_name = "PATH")]
    binary: std::path::PathBuf,
    /// Run only cases whose name starts with this prefix
    #[arg(long, value_name = "PREFIX")]
    only: Option<String>,
}

pub fn run() -> ExitCode {
    let cli = Cli::parse();
    let binary = match cli.binary.canonicalize() {
        Ok(binary) => binary,
        Err(error) => {
            eprintln!(
                "webprobe-solver-fixtures: {}: {error}",
                cli.binary.display()
            );
            return ExitCode::from(2);
        }
    };
    let cases: Vec<Case> = vec![
        ("key-absent-sends-nothing", key_absent),
        (
            "no-key-is-the-reason-before-anything-else",
            no_key_before_nothing_else,
        ),
        ("key-present-solves-and-reloads", key_present),
        ("ceiling-stops-the-process", ceiling),
        ("ceiling-zero-sends-nothing", ceiling_zero),
        ("target-limit-two-attempts-however-reached", target_limit),
        (
            "ask-again-across-navigations-stops",
            ask_again_across_navigations,
        ),
        ("challenge-returning-after-success-stops", repeat),
        ("failed-solve-is-never-retried", failed_solve),
        ("vendor-failed-task-is-named", vendor_failed),
        ("key-never-reaches-a-log-line-or-error", key_redacted),
        ("key-read-late-once-and-only-to-solve", key_read_late),
        ("key-that-cannot-be-read-sends-nothing", key_unread),
        ("page-kind-needs-a-proxy", no_proxy),
        ("h-widget-has-no-task", h_widget_has_no_task),
        ("widget-solved-once-without-reload", widget_once),
        ("widget-limit-is-a-line-not-a-failure", widget_limit),
        ("widget-without-sitekey-is-not-sent", widget_no_sitekey),
        ("no-time-left-sends-nothing", no_time),
        ("stop-text-names-host-kind-and-counts", stop_text),
        ("host-of-a-page-url", host_of),
        ("proxy-string-for-the-vendor", proxy_string),
        (
            "binary-help-hides-declared-automation",
            binary::help_hides_declared_automation,
        ),
        ("binary-short-key-is-usage", binary::short_key_is_usage),
        (
            "binary-declared-automation-reads-no-key",
            binary::declared_automation_reads_no_key,
        ),
        (
            "binary-earlier-flag-name-is-unknown",
            binary::retired_flag_is_unknown,
        ),
        (
            "binary-max-solves-takes-a-number",
            binary::max_solves_takes_a_number,
        ),
    ];
    let selected: Vec<_> = cases
        .iter()
        .filter(|(name, _)| {
            cli.only
                .as_deref()
                .is_none_or(|prefix| name.starts_with(prefix))
        })
        .collect();
    if selected.is_empty() {
        println!("FAIL no case selected; an empty run is never a pass");
        return ExitCode::from(1);
    }
    let mut failed = 0usize;
    for (name, case) in &selected {
        match case(&binary) {
            problems if problems.is_empty() => println!("case {name} ok"),
            problems => {
                failed += 1;
                println!("case {name} FAIL {}", problems.join("; "));
            }
        }
    }
    println!("solver suite: {} cases, {failed} failed", selected.len());
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// A solver keyed on the stub, with `max_solves` and the proxy a run
/// declares. Built on the stub alone: a case has no way to the
/// production client.
fn solver(stub: &stub::Stub, keyed: bool, max_solves: usize, proxy: Option<&str>) -> Solver {
    let mut launch = SolverLaunch::new(None, max_solves);
    launch.keyed = keyed;
    launch.client = keyed.then(|| Client::at(stub.base(), STUB_KEY));
    launch.proxy = proxy.map(str::to_owned);
    Solver::new(launch)
}

/// A solver whose key is read late from the stub, and how often it was.
fn late(stub: &stub::Stub, found: bool, max_solves: usize) -> (Solver, Arc<Mutex<usize>>) {
    let reads = Arc::new(Mutex::new(0));
    let (counted, base) = (Arc::clone(&reads), stub.base().to_owned());
    let later = Later::new(move |_| {
        *counted.lock().expect("the count") += 1;
        match found {
            true => Ok(Client::at(&base, STUB_KEY)),
            false => Err("the key could not be read from op://a/b/c".to_owned()),
        }
    });
    let mut launch = SolverLaunch::later(later, max_solves);
    launch.proxy = Some("http:proxy.example:8080".to_owned());
    (Solver::new(launch), reads)
}

fn key_read_late(_: &std::path::Path) -> Problems {
    let stub = clearing();
    let mut problems = Vec::new();
    for (probes, max_solves, want) in [
        (vec![site::clear()], 5, 0),
        (vec![site::challenge(GUARDED), site::clear()], 0, 0),
        (vec![site::challenge(GUARDED), site::clear()], 5, 1),
    ] {
        let (mut solver, reads) = late(&stub, true, max_solves);
        let mut page = FakePage {
            probes,
            ..FakePage::default()
        };
        let _ = solver.pass(&mut page, Duration::from_secs(30));
        let read = *reads.lock().expect("the count");
        require(&mut problems, read == want, "the key is read only to solve");
    }
    problems
}

fn key_unread(_: &std::path::Path) -> Problems {
    let stub = clearing();
    let mut problems = Vec::new();
    let (mut solver, reads) = late(&stub, false, 5);
    for _ in 0..2 {
        let mut page = FakePage {
            probes: vec![site::challenge(GUARDED), site::clear()],
            ..FakePage::default()
        };
        match stopped(solver.pass(&mut page, Duration::from_secs(30))) {
            Ok(stop) => require(
                &mut problems,
                matches!(stop, Stop::KeyUnread { .. }) && stop.to_string().contains("op://a/b/c"),
                "the stop names the item that was not read",
            ),
            Err(why) => problems.push(why),
        }
    }
    require(&mut problems, stub.requests().is_empty(), "nothing is sent");
    require(
        &mut problems,
        *reads.lock().expect("the count") == 1 && solver.spent() == 0,
        "one read, and no solve counted",
    );
    problems
}

/// A stub answering `createTask` with `create` and `getTaskResult`
/// with `result`.
fn answering(create: serde_json::Value, result: serde_json::Value) -> stub::Stub {
    stub::Stub::start(std::sync::Arc::new(move |path, _| {
        if path.ends_with("/createTask") {
            create.clone()
        } else {
            result.clone()
        }
    }))
}

/// A clearing stub: every task is created and every result is the
/// The clearance a challenge page sets.
fn clearing() -> stub::Stub {
    answering(stub::created("task-1"), stub::ready(stub::clearance()))
}

/// The stop a pass ended with, or the failure of something else.
fn stopped(result: Result<(), Fault>) -> Result<Stop, String> {
    match result {
        Ok(()) => Err("the pass ended without a stop".to_owned()),
        Err(Fault::Stop(stop)) => Ok(stop),
        Err(Fault::Page(why)) => Err(format!("the page: {why}")),
    }
}

/// A helper for a case that must stop: the stop, or a recorded problem
/// and a stop unlike any the case expects.
trait MustStop {
    fn unwrap_or_default_stop(self, problems: &mut Problems) -> Stop;
}

impl MustStop for Result<Stop, String> {
    fn unwrap_or_default_stop(self, problems: &mut Problems) -> Stop {
        match self {
            Ok(stop) => stop,
            Err(why) => {
                problems.push(why);
                Stop::Unsolvable {
                    host: String::new(),
                    kind: Kind::Page,
                    noun: Kind::Page.noun(),
                    why: String::new(),
                }
            }
        }
    }
}

fn require(problems: &mut Problems, holds: bool, what: &str) {
    if !holds {
        problems.push(what.to_owned());
    }
}

fn create_tasks(stub: &stub::Stub) -> Vec<serde_json::Value> {
    stub.requests()
        .into_iter()
        .filter(|(path, _)| path.ends_with("/createTask"))
        .map(|(_, body)| body)
        .collect()
}

const GUARDED: &str = "https://guarded.example/page";

fn key_absent(_: &std::path::Path) -> Problems {
    let stub = clearing();
    let mut problems = Vec::new();
    let mut solver = solver(&stub, false, 5, Some("http:proxy.example:8080"));
    let mut page = FakePage {
        probes: vec![site::challenge(GUARDED), site::clear()],
        ..FakePage::default()
    };
    let stop = stopped(solver.pass(&mut page, Duration::from_secs(30))).unwrap_or_else(|why| {
        problems.push(why);
        Stop::NoKey {
            host: String::new(),
            kind: Kind::Page,
            noun: "",
        }
    });
    require(
        &mut problems,
        stop == Stop::NoKey {
            host: "guarded.example".to_owned(),
            kind: Kind::Page,
            noun: Kind::Page.noun(),
        },
        "a challenge without a key is the NoKey stop for guarded.example",
    );
    require(
        &mut problems,
        stop.to_string().contains(webprobe_solver::KEY_ENV),
        "the stop names the environment variable",
    );
    require(
        &mut problems,
        stub.requests().is_empty(),
        "nothing is sent without a key",
    );
    require(
        &mut problems,
        solver.spent() == 0,
        "nothing is counted without a key",
    );
    require(&mut problems, page.reloads == 0, "the page is not reloaded");
    require(
        &mut problems,
        solver.take_log() == vec![format!("solving: {stop}")],
        "exactly one log line, the stop",
    );
    problems
}

fn key_present(_: &std::path::Path) -> Problems {
    let stub = clearing();
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 5, Some("http:proxy.example:8080"));
    let mut page = FakePage {
        probes: vec![site::challenge(GUARDED), site::clear()],
        ..FakePage::default()
    };
    match solver.pass(&mut page, Duration::from_secs(30)) {
        Ok(()) => {}
        Err(Fault::Stop(stop)) => problems.push(format!("a keyed pass stopped: {stop}")),
        Err(Fault::Page(why)) => problems.push(why),
    }
    let sent = create_tasks(&stub);
    require(&mut problems, sent.len() == 1, "one task is created");
    if let Some(body) = sent.first() {
        require(
            &mut problems,
            body.pointer("/task/type").and_then(|v| v.as_str()) == Some("AntiCloudflareTask"),
            "the task is the page kind's",
        );
        require(
            &mut problems,
            body.pointer("/task/proxy").and_then(|v| v.as_str()) == Some("http:proxy.example:8080"),
            "the task names the run's proxy",
        );
        require(
            &mut problems,
            body.get("clientKey").and_then(|v| v.as_str()) == Some(STUB_KEY),
            "the request carries the key",
        );
    }
    require(
        &mut problems,
        page.reloads == 1,
        "the page is reloaded once after a solve",
    );
    require(
        &mut problems,
        page.applied.len() == 1,
        "the solution is applied once",
    );
    require(&mut problems, solver.spent() == 1, "one solve is counted");
    let log = solver.take_log();
    require(
        &mut problems,
        log.len() == 1
            && log[0].starts_with(
                "solving: solve 1 of at most 5: attempt 1 for guarded.example: the page kind: \
                 solved in ",
            )
            && log[0].ends_with(" ms"),
        "one line names the attempt and its outcome",
    );
    problems
}

// The reason a challenge gives when the key is missing is the missing
// key, whatever else the challenge would have needed: a run with neither
// a key nor a proxy is told about the key.
fn no_key_before_nothing_else(_: &std::path::Path) -> Problems {
    let stub = clearing();
    let mut problems = Vec::new();
    let mut solver = solver(&stub, false, 5, None);
    let mut page = FakePage {
        probes: vec![site::challenge(GUARDED)],
        ..FakePage::default()
    };
    let stop = stopped(solver.pass(&mut page, Duration::from_secs(30))).unwrap_or_else(|why| {
        problems.push(why);
        Stop::NoKey {
            host: String::new(),
            kind: Kind::Page,
            noun: "",
        }
    });
    require(
        &mut problems,
        matches!(stop, Stop::NoKey { .. }) && stop.to_string().contains(webprobe_solver::KEY_ENV),
        "with neither a key nor a proxy the stop is the missing key",
    );
    problems
}

fn ceiling(_: &std::path::Path) -> Problems {
    let stub = clearing();
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 2, Some("http:proxy.example:8080"));
    for host in ["https://a.example/", "https://b.example/"] {
        let mut page = FakePage {
            probes: vec![site::challenge(host), site::clear()],
            ..FakePage::default()
        };
        if let Err(why) = solver.pass(&mut page, Duration::from_secs(30)) {
            problems.push(format!("{host} was not solved: {why:?}"));
        }
    }
    let mut third = FakePage {
        probes: vec![site::challenge("https://c.example/")],
        ..FakePage::default()
    };
    let stop = stopped(solver.pass(&mut third, Duration::from_secs(30))).unwrap_or_else(|why| {
        problems.push(why);
        Stop::Ceiling {
            host: String::new(),
            kind: Kind::Page,
            noun: "",
            attempts: 0,
            max_solves: 0,
        }
    });
    let text = stop.to_string();
    require(
        &mut problems,
        text.contains("c.example")
            && text.contains("already started 2 automatic solve(s), its per-process ceiling (2)"),
        "the ceiling stop names the host and the count",
    );
    require(
        &mut problems,
        create_tasks(&stub).len() == 2,
        "the ceiling sends nothing past it",
    );
    problems
}

fn ceiling_zero(_: &std::path::Path) -> Problems {
    let stub = clearing();
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 0, Some("http:proxy.example:8080"));
    let mut page = FakePage {
        probes: vec![site::challenge(GUARDED)],
        ..FakePage::default()
    };
    let stop = stopped(solver.pass(&mut page, Duration::from_secs(30))).unwrap_or_else(|why| {
        problems.push(why);
        Stop::Ceiling {
            host: String::new(),
            kind: Kind::Page,
            noun: "",
            attempts: 0,
            max_solves: 0,
        }
    });
    require(
        &mut problems,
        stop.to_string().contains("per-process ceiling (0)"),
        "a ceiling of 0 is the ceiling stop",
    );
    require(
        &mut problems,
        stub.requests().is_empty(),
        "a ceiling of 0 sends nothing, ever",
    );
    problems
}

fn target_limit(_: &std::path::Path) -> Problems {
    // The host's two attempts end differently: one solved, one the
    // vendor refused. A third ask is the target limit, since the
    // challenge did not come back after a success.
    let calls = Arc::new(Mutex::new(0usize));
    let stub = stub::Stub::start(Arc::new({
        let calls = Arc::clone(&calls);
        move |path, _| {
            if path.ends_with("/getTaskResult") {
                return stub::ready(stub::clearance());
            }
            let mut calls = calls.lock().expect("the stub's count");
            *calls += 1;
            match *calls {
                1 => stub::created("task-1"),
                _ => stub::refused("ERROR_ZERO_BALANCE", "Insufficient account balance"),
            }
        }
    }));
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 5, Some("http:proxy.example:8080"));
    let mut page = FakePage {
        probes: vec![site::challenge(GUARDED), site::clear()],
        ..FakePage::default()
    };
    if let Err(why) = solver.pass(&mut page, Duration::from_secs(30)) {
        problems.push(format!(
            "the first navigation to the host was not solved: {why:?}"
        ));
    }
    let mut page = FakePage {
        probes: vec![site::challenge(GUARDED)],
        ..FakePage::default()
    };
    let stop = stopped(solver.pass(&mut page, Duration::from_secs(30)))
        .unwrap_or_default_stop(&mut problems);
    require(
        &mut problems,
        matches!(stop, Stop::SolverFailed { attempt: 2, .. }),
        "the second navigation's solve is the failed one, its second attempt",
    );
    solver.take_log();
    let mut third = FakePage {
        probes: vec![site::challenge(GUARDED)],
        ..FakePage::default()
    };
    let stop = stopped(solver.pass(&mut third, Duration::from_secs(30)))
        .unwrap_or_default_stop(&mut problems);
    let text = stop.to_string();
    require(
        &mut problems,
        matches!(
            stop,
            Stop::TargetLimit {
                attempts: 2,
                limit: 2,
                ..
            }
        ) && text.contains("guarded.example")
            && text.contains("after 2 solve attempt(s)")
            && text.contains("a third is never started"),
        "the third ask of a host is the target-limit stop naming two attempts",
    );
    require(
        &mut problems,
        create_tasks(&stub).len() == 2,
        "a third task is never created for the host",
    );
    require(
        &mut problems,
        third.reloads == 0,
        "nothing is solved, so nothing is reloaded",
    );
    require(
        &mut problems,
        solver.take_log() == vec![format!("solving: {text}")],
        "one summary line names the stop",
    );
    problems
}

fn ask_again_across_navigations(_: &std::path::Path) -> Problems {
    // Each navigation's solve reports success, and the next navigation
    // meets the same challenge again: the host keeps asking.
    let stub = clearing();
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 5, Some("http:proxy.example:8080"));
    for round in 1..=2 {
        let mut page = FakePage {
            probes: vec![site::challenge(GUARDED), site::clear()],
            ..FakePage::default()
        };
        if let Err(why) = solver.pass(&mut page, Duration::from_secs(30)) {
            problems.push(format!(
                "navigation {round} to the host was not solved: {why:?}"
            ));
        }
    }
    solver.take_log();
    let mut third = FakePage {
        probes: vec![site::challenge(GUARDED)],
        ..FakePage::default()
    };
    let stop = stopped(solver.pass(&mut third, Duration::from_secs(30)))
        .unwrap_or_default_stop(&mut problems);
    let text = stop.to_string();
    require(
        &mut problems,
        matches!(
            stop,
            Stop::Repeat {
                attempts: 2,
                repeats: 2,
                limit: 2,
                ..
            }
        ) && text.contains("guarded.example kept asking"),
        "a third navigation that meets the challenge again is the repeat stop",
    );
    require(
        &mut problems,
        create_tasks(&stub).len() == 2 && solver.spent() == 2,
        "nothing more is sent for the host, however the challenge is reached",
    );
    require(
        &mut problems,
        solver.take_log() == vec![format!("solving: {text}")],
        "one summary line names the stop",
    );
    problems
}

fn repeat(_: &std::path::Path) -> Problems {
    let stub = clearing();
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 5, Some("http:proxy.example:8080"));
    // The challenge is there at every probe: it comes back after each
    // solve that reported success.
    let mut page = FakePage {
        probes: vec![site::challenge(GUARDED)],
        ..FakePage::default()
    };
    let stop = stopped(solver.pass(&mut page, Duration::from_secs(30))).unwrap_or_else(|why| {
        problems.push(why);
        Stop::Repeat {
            host: String::new(),
            kind: Kind::Page,
            noun: "",
            attempts: 0,
            repeats: 0,
            limit: 0,
        }
    });
    let text = stop.to_string();
    require(
        &mut problems,
        matches!(
            stop,
            Stop::Repeat {
                attempts: 2,
                repeats: 2,
                limit: 2,
                ..
            }
        ),
        "a challenge that returns after two successful solves is the repeat stop",
    );
    require(
        &mut problems,
        text.contains("guarded.example kept asking")
            && text.contains(
                "the page kind came back 2 time(s) after 2 solve \
                             attempt(s) had reported success",
            )
            && text.contains("nothing more is sent for guarded.example in this run"),
        "the repeat stop names the host, the challenge and the counts",
    );
    require(
        &mut problems,
        create_tasks(&stub).len() == 2,
        "two attempts, and no third",
    );
    require(
        &mut problems,
        page.reloads == 2,
        "the page is reloaded after each solve",
    );
    let log = solver.take_log();
    require(
        &mut problems,
        log.len() == 3
            && log[0].contains(": attempt 1 for guarded.example:")
            && log[1].contains(": attempt 2 for guarded.example:")
            && log[2] == format!("solving: {text}"),
        "one line per attempt with its outcome, then one summary line",
    );
    problems
}

fn failed_solve(_: &std::path::Path) -> Problems {
    let stub = answering(
        stub::refused("ERROR_ZERO_BALANCE", "Insufficient account balance"),
        stub::ready(stub::clearance()),
    );
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 5, Some("http:proxy.example:8080"));
    let mut page = FakePage {
        probes: vec![site::challenge(GUARDED)],
        ..FakePage::default()
    };
    let stop = stopped(solver.pass(&mut page, Duration::from_secs(30))).unwrap_or_else(|why| {
        problems.push(why);
        Stop::SolverFailed {
            host: String::new(),
            kind: Kind::Page,
            noun: "",
            attempt: 0,
            max_solves: 0,
            why: String::new(),
        }
    });
    let text = stop.to_string();
    require(
        &mut problems,
        text.contains(
            "the solve of the page kind on guarded.example failed (attempt 1 of \
             at most 5 in this run): the solving service refused the task: ERROR_ZERO_BALANCE: Insufficient \
             account balance; a failed solve is never retried",
        ),
        "a refused task is the solver-failed stop, naming the vendor's reason",
    );
    require(
        &mut problems,
        create_tasks(&stub).len() == 1,
        "a failed solve is not retried",
    );
    require(
        &mut problems,
        page.reloads == 0,
        "nothing was solved, so nothing is reloaded",
    );
    require(
        &mut problems,
        solver.take_log().len() == 1,
        "the attempt's line is the whole notice",
    );
    problems
}

fn vendor_failed(_: &std::path::Path) -> Problems {
    let stub = answering(
        stub::created("task-1"),
        serde_json::json!({
            "errorId": 1,
            "errorCode": "ERROR_TASK_TIMEOUT",
            "errorDescription": "The recognition did not succeed in 120 seconds",
        }),
    );
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 5, Some("http:proxy.example:8080"));
    let mut page = FakePage {
        probes: vec![site::challenge(GUARDED)],
        ..FakePage::default()
    };
    let stop = stopped(solver.pass(&mut page, Duration::from_secs(30))).unwrap_or_else(|why| {
        problems.push(why);
        Stop::SolverFailed {
            host: String::new(),
            kind: Kind::Page,
            noun: "",
            attempt: 0,
            max_solves: 0,
            why: String::new(),
        }
    });
    require(
        &mut problems,
        stop.to_string()
            .contains("the solving service failed the task: ERROR_TASK_TIMEOUT"),
        "an error from getTaskResult is a task that failed, never one refused",
    );
    problems
}

fn key_redacted(_: &std::path::Path) -> Problems {
    // The stub does what no vendor should: it answers with the key.
    let stub = answering(
        stub::refused(
            "ERROR_KEY_DENIED_ACCESS",
            &format!("Wrong account key {STUB_KEY}"),
        ),
        stub::ready(stub::clearance()),
    );
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 5, Some("user:secret@proxy.example:8080"));
    let mut page = FakePage {
        probes: vec![site::challenge(GUARDED)],
        ..FakePage::default()
    };
    let stop = match solver.pass(&mut page, Duration::from_secs(30)) {
        Err(Fault::Stop(stop)) => stop,
        _ => {
            problems.push("the pass did not stop on the refusal".to_owned());
            return problems;
        }
    };
    let shown = format!("{stop}{:?}", solver.take_log());
    require(
        &mut problems,
        !shown.contains(STUB_KEY) && shown.contains("[credential]"),
        "the key never appears in an error or a log line",
    );
    problems
}

fn no_proxy(_: &std::path::Path) -> Problems {
    let stub = clearing();
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 5, None);
    let mut page = FakePage {
        probes: vec![site::challenge(GUARDED)],
        ..FakePage::default()
    };
    let stop = stopped(solver.pass(&mut page, Duration::from_secs(30))).unwrap_or_else(|why| {
        problems.push(why);
        Stop::Unsolvable {
            host: String::new(),
            kind: Kind::Page,
            noun: "",
            why: String::new(),
        }
    });
    require(
        &mut problems,
        stop.to_string().contains(
            "the page kind is on guarded.example and it was not solved: the page \
             kind is solved only through a proxy",
        ),
        "the page kind without a proxy says why nothing is sent",
    );
    require(
        &mut problems,
        stub.requests().is_empty(),
        "nothing is sent without a proxy",
    );
    problems
}

fn h_widget_has_no_task(_: &std::path::Path) -> Problems {
    let stub = clearing();
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 5, None);
    let mut page = FakePage {
        probes: vec![site::widget(GUARDED, Kind::HWidget, "site-key")],
        ..FakePage::default()
    };
    let outcome = solver.pass(&mut page, Duration::from_secs(30));
    require(
        &mut problems,
        matches!(outcome, Ok(())),
        "a widget is the real page's own: the navigation stands",
    );
    let log = solver.take_log();
    require(
        &mut problems,
        log.len() == 1
            && log[0].contains("an embedded h widget")
            && log[0].contains(
                "the solving service \
             takes no task for this kind of widget",
            ),
        "the line says the service takes no task for this widget",
    );
    require(
        &mut problems,
        stub.requests().is_empty(),
        "nothing is sent for this widget",
    );
    problems
}

fn widget_once(_: &std::path::Path) -> Problems {
    let stub = answering(
        stub::created("task-1"),
        stub::ready(stub::token("widget-token")),
    );
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 5, None);
    let mut page = FakePage {
        probes: vec![site::widget(
            "https://forms.example/login",
            Kind::Turnstile,
            "0x4AAAAAAA-site-key",
        )],
        ..FakePage::default()
    };
    if let Err(why) = solver.pass(&mut page, Duration::from_secs(30)) {
        problems.push(format!("a widget pass failed: {why:?}"));
    }
    require(
        &mut problems,
        page.reloads == 0,
        "a widget is solved without a reload",
    );
    require(
        &mut problems,
        page.probed == 1,
        "the page is looked at once",
    );
    let sent = create_tasks(&stub);
    require(
        &mut problems,
        sent.len() == 1
            && sent[0].pointer("/task/type").and_then(|v| v.as_str())
                == Some("AntiTurnstileTaskProxyLess")
            && sent[0].pointer("/task/websiteKey").and_then(|v| v.as_str())
                == Some("0x4AAAAAAA-site-key"),
        "the Turnstile task is built from the widget's sitekey",
    );
    require(
        &mut problems,
        page.applied.len() == 1 && page.applied[0].1.token == "widget-token",
        "the token is applied to the page",
    );
    problems
}

fn widget_limit(_: &std::path::Path) -> Problems {
    let stub = answering(
        stub::created("task-1"),
        stub::ready(stub::token("widget-token")),
    );
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 5, None);
    let host = "https://forms.example/login";
    for _ in 0..2 {
        let mut page = FakePage {
            probes: vec![site::widget(host, Kind::GWidget, "site-key")],
            ..FakePage::default()
        };
        if let Err(why) = solver.pass(&mut page, Duration::from_secs(30)) {
            problems.push(format!("a widget pass failed: {why:?}"));
        }
    }
    solver.take_log();
    let mut third = FakePage {
        probes: vec![site::widget(host, Kind::GWidget, "site-key")],
        ..FakePage::default()
    };
    if let Err(why) = solver.pass(&mut third, Duration::from_secs(30)) {
        problems.push(format!("a widget limit failed the navigation: {why:?}"));
    }
    let log = solver.take_log();
    require(
        &mut problems,
        create_tasks(&stub).len() == 2,
        "a host's widget is solved at most twice",
    );
    require(
        &mut problems,
        log.len() == 1 && log[0].starts_with("solving: stopped: forms.example kept asking"),
        "the limit is one summary line, never a failure of the navigation",
    );
    problems
}

fn widget_no_sitekey(_: &std::path::Path) -> Problems {
    let stub = clearing();
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 5, None);
    let mut page = FakePage {
        probes: vec![site::widget(
            "https://forms.example/login",
            Kind::GWidget,
            "",
        )],
        ..FakePage::default()
    };
    if let Err(why) = solver.pass(&mut page, Duration::from_secs(30)) {
        problems.push(format!(
            "a sitekey-less widget failed the navigation: {why:?}"
        ));
    }
    require(
        &mut problems,
        stub.requests().is_empty() && solver.spent() == 0,
        "a widget without a sitekey is not sent, and not counted",
    );
    problems
}

fn no_time(_: &std::path::Path) -> Problems {
    let stub = clearing();
    let mut problems = Vec::new();
    let mut solver = solver(&stub, true, 5, Some("http:proxy.example:8080"));
    let mut page = FakePage {
        probes: vec![site::challenge(GUARDED)],
        ..FakePage::default()
    };
    let stop = stopped(solver.pass(&mut page, Duration::ZERO)).unwrap_or_else(|why| {
        problems.push(why);
        Stop::SolverFailed {
            host: String::new(),
            kind: Kind::Page,
            noun: "",
            attempt: 0,
            max_solves: 0,
            why: String::new(),
        }
    });
    require(
        &mut problems,
        stop.to_string()
            .contains("the step's time ran out before the solve finished (0 ms was given to it)"),
        "a solve with no time left says so",
    );
    require(
        &mut problems,
        stub.requests().is_empty(),
        "a solve with no time left is never sent",
    );
    problems
}

fn stop_text(_: &std::path::Path) -> Problems {
    let mut problems = Vec::new();
    let host = "kept.example";
    let noun = Kind::Page.noun();
    let stops = [
        Stop::NoKey {
            host: host.to_owned(),
            kind: Kind::Page,
            noun,
        },
        Stop::Ceiling {
            host: host.to_owned(),
            kind: Kind::Page,
            noun,
            attempts: 5,
            max_solves: 5,
        },
        Stop::Repeat {
            host: host.to_owned(),
            kind: Kind::Page,
            noun,
            attempts: 2,
            repeats: 2,
            limit: 2,
        },
        Stop::TargetLimit {
            host: host.to_owned(),
            kind: Kind::Page,
            noun,
            attempts: 2,
            limit: 2,
        },
        Stop::SolverFailed {
            host: host.to_owned(),
            kind: Kind::Page,
            noun,
            attempt: 2,
            max_solves: 5,
            why: "why".to_owned(),
        },
        Stop::Unsolvable {
            host: host.to_owned(),
            kind: Kind::Page,
            noun,
            why: "why".to_owned(),
        },
    ];
    for stop in &stops {
        let text = stop.to_string();
        require(
            &mut problems,
            text.contains(host) && text.contains("the page kind"),
            "every stop names the host and the challenge",
        );
        require(
            &mut problems,
            stop.host() == host && stop.kind() == Kind::Page,
            "every stop gives up its host and kind",
        );
    }
    require(
        &mut problems,
        !stops[0].is_limit()
            && !stops[4].is_limit()
            && !stops[5].is_limit()
            && stops[1..4].iter().all(Stop::is_limit),
        "the ceiling, the repeat and the target limit are the limits",
    );
    problems
}

fn host_of(_: &std::path::Path) -> Problems {
    let mut problems = Vec::new();
    for (url, host) in [
        ("https://example.com/a/b?c#d", "example.com"),
        ("http://example.com:8080/", "example.com:8080"),
        ("https://user:pass@example.com/", "example.com"),
        ("https://[::1]:8443/x", "::1"),
        ("https://EXAMPLE.com/", "EXAMPLE.com"),
    ] {
        require(
            &mut problems,
            webprobe_solver::host_of(url) == host,
            &format!("{url} is hosted by {host}"),
        );
    }
    problems
}

fn proxy_string(_: &std::path::Path) -> Problems {
    let mut problems = Vec::new();
    for (url, credential, want) in [
        ("http://proxy.example:8080", None, "http:proxy.example:8080"),
        (
            "http://proxy.example:8080",
            Some("user:secret"),
            "http:proxy.example:8080:user:secret",
        ),
        (
            "https://proxy.example:3128/",
            None,
            "http:proxy.example:3128",
        ),
        (
            "http://proxy.example:8080",
            Some("  "),
            "http:proxy.example:8080",
        ),
    ] {
        require(
            &mut problems,
            webprobe_solver::proxy_string(url, credential) == want,
            &format!("{url} with {credential:?} is {want}"),
        );
    }
    problems
}
