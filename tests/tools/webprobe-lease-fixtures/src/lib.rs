//! The lease fixture suite. Every ledger it touches lives in a per-run
//! scratch directory; the real default roots are never created.

pub mod admit_cases;
pub mod cgroup_cases;
pub mod learn_cases;
pub mod liveness_cases;
pub mod locate_cases;
pub mod mint_cases;
pub mod probe_cases;
pub mod progress_cases;
pub mod queue_cases;
pub mod record_cases;
pub mod release_cases;
pub mod scan;
pub mod structural;
pub mod survey_cases;

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Output};

/// The tool's own harness failure, outside any verdict.
pub(crate) const TOOL_FAILURE: u8 = 2;

/// One suite verdict line per case; the run exits 1 on any failure.
#[derive(Default)]
pub(crate) struct Report {
    failures: Vec<String>,
    passed: usize,
    elided: Vec<String>,
}

impl Report {
    pub(crate) fn check(&mut self, name: &str, result: Result<(), String>) {
        match result {
            Ok(()) => {
                self.passed += 1;
                println!("case {name} ok");
            }
            Err(why) => {
                self.failures.push(format!("{name}: {why}"));
                println!("case {name} FAIL: {why}");
            }
        }
    }

    /// Evidence without a verdict: a case that cannot be exercised on
    /// this host is named, never silently passed.
    pub(crate) fn elide(&mut self, name: &str, why: &str) {
        self.elided.push(format!("{name}: {why}"));
        println!("case {name} ELIDED: {why}");
    }

    pub(crate) fn finish(self) -> ExitCode {
        println!(
            "lease fixtures: {} passed, {} failed, {} elided",
            self.passed,
            self.failures.len(),
            self.elided.len()
        );
        for failure in &self.failures {
            eprintln!("webprobe-lease-fixtures: {failure}");
        }
        if self.failures.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }
}

/// A per-run scratch directory, removed on drop unless kept.
pub(crate) struct Scratch {
    pub(crate) dir: PathBuf,
    keep: bool,
}

impl Scratch {
    pub(crate) fn new(tag: &str, keep: bool) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "webprobe-lease-fixtures-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("a fresh scratch directory");
        Self { dir, keep }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// Runs this same binary as a child, with only the given environment.
/// The child modes are lease behaviors exercised from a second real
/// process; they never run the `run` suite by accident because every
/// child mode is named `__…`.
pub(crate) fn child(args: &[&str], env: &[(&str, &str)], cwd: Option<&Path>) -> Output {
    let exe = std::env::current_exe().expect("the current binary");
    let mut command = Command::new(exe);
    command.stdin(std::process::Stdio::null());
    command.args(args).env_clear();
    for (key, value) in env {
        command.env(key, value);
    }
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    command
        .output()
        .unwrap_or_else(|e| panic!("child {args:?}: {e}"))
}

/// The current effective uid.
pub(crate) fn euid() -> u32 {
    // SAFETY: geteuid cannot fail.
    unsafe { libc::geteuid() }
}

/// Parses the suite entry point's arguments and dispatches.
pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("run") => run_suite(args.iter().any(|a| a == "--keep")),
        // Child modes, driven by the suite through `child()`.
        Some("__locate") => child_locate(),
        Some("__hold") => child_hold(&args[1..]),
        Some("__fence-hold") => child_fence_hold(&args[1..]),
        Some("__fence-op") => child_fence_op(&args[1..]),
        Some("__chain-hold") => child_chain_hold(&args[1..]),
        Some("__fence-body") => child_fence_body(&args[1..]),
        Some("__mint") => child_mint(&args[1..]),
        Some("__claim") => child_claim(&args[1..]),
        Some("__fresh") => mint_cases::child_fresh(&args[1..]),
        Some("__probe") => probe_cases::child_probe(&args[1..]),
        Some("__probe-budget") => probe_cases::child_probe_budget(&args[1..]),
        Some("__learn") => learn_cases::child_learn(&args[1..]),
        Some("__survey-hold") => ExitCode::from(survey_cases::holder_child(&args[1..])),
        Some("__queue") => queue_cases::child_queue(&args[1..]),
        Some("__over") => cgroup_cases::child_over(&args[1..]),
        Some("__hog") => cgroup_cases::child_hog(&args[1..]),
        Some("__guarded") => release_cases::child_guarded(&args[1..]),
        Some("__holder") => release_cases::child_holder(&args[1..]),
        Some("__holder-serve") => release_cases::child_holder_serve(&args[1..]),
        Some("__holder-chromium") => release_cases::child_holder_chromium(&args[1..]),
        Some("__guarded-chromium") => release_cases::child_guarded_chromium(&args[1..]),
        _ => {
            eprintln!("usage: webprobe-lease-fixtures [run [--keep]]");
            ExitCode::from(TOOL_FAILURE)
        }
    }
}

/// The real default roots; the suite must leave them as it found them.
const REAL_ROOTS: &[&str] = &["/run/webprobe", "/tmp/webprobe"];

fn run_suite(keep: bool) -> ExitCode {
    let mut report = Report::default();
    let before: Vec<bool> = REAL_ROOTS.iter().map(|r| Path::new(r).exists()).collect();
    let scratch = Scratch::new("run", keep);
    locate_cases::run(&mut report, &scratch);
    liveness_cases::run(&mut report, &scratch);
    mint_cases::run(&mut report, &scratch);
    record_cases::run(&mut report, &scratch);
    record_cases::roundtrip(&mut report, &scratch);
    probe_cases::run(&mut report, &scratch);
    admit_cases::run(&mut report, &scratch);
    learn_cases::run(&mut report, &scratch);
    survey_cases::run(&mut report, &scratch);
    queue_cases::run(&mut report, &scratch);
    cgroup_cases::run(&mut report, &scratch);
    release_cases::run(&mut report, &scratch);
    progress_cases::run(&mut report, &scratch.dir);
    structural::run(&mut report);
    for (root, existed) in REAL_ROOTS.iter().zip(before) {
        let created = !existed && Path::new(root).exists();
        report.check(
            &format!("real-root-untouched {root}"),
            if created {
                Err("the suite created a real ledger root".to_string())
            } else {
                Ok(())
            },
        );
    }
    if keep {
        println!("scratch kept at {}", scratch.dir.display());
    }
    report.finish()
}

/// Prints `ok <root> <layout>` or `err <code>` for the real
/// environment-driven `locate()`.
fn child_locate() -> ExitCode {
    match webprobe_lease::locate() {
        Ok(ledger) => println!(
            "ok {} {}",
            ledger.root().display(),
            match ledger.layout() {
                webprobe_lease::Layout::Flat => "flat",
                webprobe_lease::Layout::Nested => "nested",
            }
        ),
        Err(e) => println!("err {}: {e}", e.code()),
    }
    ExitCode::SUCCESS
}

/// Locates through an injected run/tmp chain with the real statfs
/// probe, then holds and releases one grant lock: `ok <root> <layout>
/// held` or `err <code>`.
fn child_chain_hold(args: &[String]) -> ExitCode {
    use webprobe_lease::{Candidates, Layout, RecordKind, StatfsProbe, locate_with};
    let [run, tmp, id] = args else {
        eprintln!("__chain-hold <run-root> <tmp-root> <id>");
        return ExitCode::from(TOOL_FAILURE);
    };
    let candidates = Candidates {
        override_env: None,
        run_root: Some(PathBuf::from(run)),
        tmp_root: PathBuf::from(tmp),
    };
    let result = locate_with(&candidates, &StatfsProbe).and_then(|ledger| {
        ledger.fence("fixture-chain-hold", |f| {
            f.hold(RecordKind::Grant, id).map(drop)
        })?;
        Ok(ledger)
    });
    match result {
        Ok(ledger) => println!(
            "ok {} {} held",
            ledger.root().display(),
            match ledger.layout() {
                Layout::Flat => "flat",
                Layout::Nested => "nested",
            }
        ),
        Err(e) => println!("err {}: {e}", e.code()),
    }
    ExitCode::SUCCESS
}

/// Holds a liveness lock and its record until stdin closes.
fn child_hold(args: &[String]) -> ExitCode {
    let (root, shape, kind, id) = match args {
        [root, shape, kind, id] => (root.clone(), shape.clone(), kind.clone(), id.clone()),
        _ => {
            eprintln!("__hold <root> <nested|flat> <ticket|grant> <id>");
            return ExitCode::from(TOOL_FAILURE);
        }
    };
    let kind = match kind.as_str() {
        "ticket" => webprobe_lease::RecordKind::Ticket,
        _ => webprobe_lease::RecordKind::Grant,
    };
    let ledger = match locate_shape(&root, &shape) {
        Ok(ledger) => ledger,
        Err(e) => {
            println!("err {}: {e}", e.code());
            return ExitCode::SUCCESS;
        }
    };
    let held = ledger.fence("fixture-hold", |f| {
        let held = f.hold(kind, &id)?;
        f.write_record(kind, &id, format!("{{\"id\":\"{id}\"}}\n").as_bytes())?;
        Ok(held)
    });
    let _held = match held {
        Ok(held) => held,
        Err(e) => {
            println!("err {}: {e}", e.code());
            return ExitCode::SUCCESS;
        }
    };
    // The lock is held outside the fence for the holder's lifetime.
    println!("HELD");
    use std::io::{Read, Write};
    let _ = std::io::stdout().flush();
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
    ExitCode::SUCCESS
}

/// Holds the fence file's flock at the libc level until stdin closes.
fn child_fence_hold(args: &[String]) -> ExitCode {
    use std::io::Read;
    let root = match args {
        [root] => PathBuf::from(root),
        _ => {
            eprintln!("__fence-hold <root>");
            return ExitCode::from(TOOL_FAILURE);
        }
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("fence"))
        .expect("the fence file to exist");
    use std::os::fd::AsRawFd;
    // SAFETY: the descriptor is open for the duration of the call.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        eprintln!("flock: {}", std::io::Error::last_os_error());
        return ExitCode::from(TOOL_FAILURE);
    }
    println!("FENCED");
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
    ExitCode::SUCCESS
}

/// Runs one fenced no-op with a bounded wait: `FENCED-OP` or
/// `err <code>`.
fn child_fence_op(args: &[String]) -> ExitCode {
    let [root, shape, wait] = args else {
        eprintln!("__fence-op <root> <nested|flat> <wait-ms>");
        return ExitCode::from(TOOL_FAILURE);
    };
    let Ok(wait) = wait.parse::<u64>() else {
        eprintln!("__fence-op: bad wait {wait:?}");
        return ExitCode::from(TOOL_FAILURE);
    };
    let result = locate_shape(root, shape).and_then(|ledger| {
        ledger.fence_within("fixture-op", std::time::Duration::from_millis(wait), |_| {
            Ok(())
        })
    });
    match result {
        Ok(()) => println!("FENCED-OP"),
        Err(e) => println!("err {}: {e}", e.code()),
    }
    ExitCode::SUCCESS
}

/// Holds the fence through the API's own closure until stdin closes.
/// Blocking inside a fence is exactly what the lease crate forbids; this
/// child exists only to occupy the fence from a second process.
fn child_fence_body(args: &[String]) -> ExitCode {
    use std::io::{Read, Write};
    let [root] = args else {
        eprintln!("__fence-body <root>");
        return ExitCode::from(TOOL_FAILURE);
    };
    let result = locate_shape(root, "nested").and_then(|ledger| {
        ledger.fence("fixture-body", |_| {
            println!("IN-FENCE");
            let _ = std::io::stdout().flush();
            let mut sink = Vec::new();
            let _ = std::io::stdin().read_to_end(&mut sink);
            Ok(())
        })
    });
    if let Err(e) = result {
        println!("err {}: {e}", e.code());
    }
    ExitCode::SUCCESS
}

/// Mints `<count>` ids through `Ledger::mint`, one per line, or prints
/// `err <code>` and stops.
fn child_mint(args: &[String]) -> ExitCode {
    let [root, count] = args else {
        eprintln!("__mint <root> <count>");
        return ExitCode::from(TOOL_FAILURE);
    };
    let Ok(count) = count.parse::<usize>() else {
        eprintln!("__mint: bad count {count:?}");
        return ExitCode::from(TOOL_FAILURE);
    };
    let ledger = match locate_shape(root, "nested") {
        Ok(ledger) => ledger,
        Err(e) => {
            println!("err {}: {e}", e.code());
            return ExitCode::SUCCESS;
        }
    };
    for _ in 0..count {
        match ledger.mint() {
            Ok(id) => println!("{id}"),
            Err(e) => {
                println!("err {}: {e}", e.code());
                break;
            }
        }
    }
    ExitCode::SUCCESS
}

/// Claims one pre-minted id: `claimed` or `err <code>`.
fn child_claim(args: &[String]) -> ExitCode {
    let [root, id] = args else {
        eprintln!("__claim <root> <ulid>");
        return ExitCode::from(TOOL_FAILURE);
    };
    let Ok(id) = id.parse::<webprobe_lease::Ulid>() else {
        eprintln!("__claim: bad id {id:?}");
        return ExitCode::from(TOOL_FAILURE);
    };
    match locate_shape(root, "nested").and_then(|ledger| ledger.claim(id)) {
        Ok(()) => println!("claimed"),
        Err(e) => println!("err {}: {e}", e.code()),
    }
    ExitCode::SUCCESS
}

pub(crate) fn locate_shape(
    root: &str,
    shape: &str,
) -> Result<webprobe_lease::Ledger, webprobe_lease::Error> {
    use webprobe_lease::{Candidates, StatfsProbe, locate_with};
    let candidates = match shape {
        "flat" => Candidates {
            override_env: None,
            run_root: None,
            tmp_root: PathBuf::from(root),
        },
        _ => Candidates::with_override(root),
    };
    locate_with(&candidates, &StatfsProbe)
}
