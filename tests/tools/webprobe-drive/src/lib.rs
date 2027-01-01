//! The real-browser drive suite: each case leases a browser, drives it
//! over CDP, and witnesses the whole-scope teardown (`/usr/bin/pgrep`
//! as the second instrument). A missing binary is a loud failure.

use std::fs;
use std::io::{BufRead as _, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use webprobe_driver::session::Session;
use webprobe_driver::{Driver, Error as DriverError, Identity, LaunchConfig};
use webprobe_lease::{
    Candidates, Class, LeaseRequest, Outcome, Parent, Probes, Request, Source, StatfsProbe,
    locate_with, now_ms,
};
use webprobe_plan::policy::BROWSER_LOG_MAX_BYTES;

/// The fixtures harness's JSON Schema validator, shared so the two
/// suites judge the session wire with one reading of the contract.
#[path = "../../webprobe-fixtures/src/jsonschema.rs"]
mod jsonschema;

#[path = "attach.rs"]
mod attach;

#[path = "solver.rs"]
mod solver;

/// The session wire contract under the repo's `contracts/`.
const SESSION_SCHEMA: &str = "webprobe-session-1.schema.json";

/// The nightly lightpanda, the retired revision the unknown-override
/// case runs: an explicit override whose version matches no verified
/// revision. Always by path, because an older build shadows it on PATH.
const NIGHTLY: &str = "/mnt/devbox/bin/lightpanda";
/// Where the kernel names its ephemeral port window; a serve port the
/// driver picked must lie below it.
const PORT_RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";
/// How long a readiness wait may take.
const READY: Duration = Duration::from_secs(30);
/// How long the redirect server holds a POST before its 303: long
/// enough that a wait polling across the redirect observes the
/// document replacement, the race the redirect rows pin.
const COMMIT_DELAY: Duration = Duration::from_millis(250);

/// One suite verdict line per case; the run exits 1 on any failure.
#[derive(Default)]
struct Report {
    failures: Vec<String>,
    passed: usize,
    elided: Vec<String>,
}

/// How a case that did not fail ended: it passed, or this host cannot
/// exercise it (the reason), which the report lists as `ELIDED`, never
/// `ok` and never `FAIL`. Only a case that returns `Elided` is elided;
/// no error text, whatever it says, can become one.
enum Verdict {
    Pass,
    Elided(String),
}

impl Report {
    fn check(&mut self, name: &str, result: Result<Verdict, String>) {
        match result {
            Ok(Verdict::Pass) => {
                self.passed += 1;
                println!("case {name} ok");
            }
            Ok(Verdict::Elided(why)) => {
                self.elided.push(format!("{name}: {why}"));
                println!("case {name} ELIDED: {why}");
            }
            Err(why) => {
                self.failures.push(format!("{name}: {why}"));
                println!("case {name} FAIL: {why}");
            }
        }
    }

    fn finish(self) -> ExitCode {
        println!(
            "drive fixtures: {} passed, {} failed, {} elided",
            self.passed,
            self.failures.len(),
            self.elided.len()
        );
        for failure in &self.failures {
            eprintln!("webprobe-drive: {failure}");
        }
        if self.failures.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }
}

/// A browser a case drives, and what the resolution knows about it.
struct Browser {
    binary: PathBuf,
    class: Class,
    /// The version a managed install's record names; `None` for an
    /// override, whose `--version` line carries the identity instead.
    version: Option<String>,
}

impl Browser {
    fn word(&self) -> &'static str {
        match self.class {
            Class::Light => "light",
            _ => "full",
        }
    }

    /// The pgrep pattern for this browser's leftovers. This tool's own
    /// argv names the light binary, so the serve word keeps the
    /// pattern from matching the suite itself.
    fn pattern(&self) -> String {
        match self.class {
            Class::Light => format!("{} serve", self.binary.display()),
            _ => self.binary.display().to_string(),
        }
    }
}

/// The suite entry point: flags, the manifest, every case in order.
/// `--light` names an explicit light override; without it every light
/// case runs the managed install, the class's default.
pub fn run() -> ExitCode {
    let mut light = String::new();
    let mut binary = String::new();
    let mut fixtures = PathBuf::from("tests/fixtures/drive");
    let mut only = String::new();
    let mut words: std::vec::IntoIter<String> =
        std::env::args().skip(1).collect::<Vec<_>>().into_iter();
    while let Some(word) = words.next() {
        let value = |flag: &str, words: &mut std::vec::IntoIter<String>| match words.next() {
            Some(value) => value,
            None => format!("drive: {flag} wants a value"),
        };
        match word.as_str() {
            "--light" => light = value("--light", &mut words),
            "--binary" => binary = value("--binary", &mut words),
            "--fixtures" => fixtures = PathBuf::from(value("--fixtures", &mut words)),
            // One case per run: a second selection would silently win,
            // so it is refused as the binary refuses a repeated flag.
            "--only" if !only.is_empty() => {
                eprintln!("webprobe-drive: --only cannot be used multiple times");
                return ExitCode::from(2);
            }
            "--only" => only = value("--only", &mut words),
            other => {
                eprintln!("webprobe-drive: unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
    }
    let rows = match manifest(&fixtures.join("expect.txt")) {
        Ok(rows) => rows,
        Err(why) => {
            eprintln!("webprobe-drive: {why}");
            return ExitCode::from(2);
        }
    };
    if rows.is_empty() {
        eprintln!("webprobe-drive: the manifest named no case");
        return ExitCode::from(2);
    }
    // A selection that matches no case would run only the witness check
    // and report it passed: a vacuous green, refused by name instead.
    if !only.is_empty() && !rows.iter().any(|row| row.name == only) {
        eprintln!("webprobe-drive: --only {only:?} names no case in the manifest");
        return ExitCode::from(2);
    }
    let mut report = Report::default();
    let mut witnesses: Vec<(String, String)> = Vec::new();
    for row in rows {
        if !only.is_empty() && only != row.name {
            continue;
        }
        if let Some(witnessed) = row.options.iter().find_map(|o| o.strip_prefix("witness=")) {
            witnesses.push((row.name.clone(), witnessed.to_owned()));
        }
        let case = Case {
            class: row.options.iter().any(|o| o == "class=full"),
            mode: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("mode="))
                .unwrap_or("journey")
                .to_owned(),
            doc: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("doc="))
                .unwrap_or_default()
                .to_owned(),
            exit: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("exit="))
                .and_then(|exit| exit.parse::<i32>().ok()),
            codes: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("codes="))
                .map(|codes| codes.split(',').map(str::to_owned).collect())
                .unwrap_or_default(),
            format: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("format="))
                .unwrap_or("text")
                .to_owned(),
            stderr_has: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("stderr="))
                .unwrap_or_default()
                .to_owned(),
            stdout_has: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("stdout="))
                .unwrap_or_default()
                .replace("%20", " ")
                .replace("%25", "%"),
            stdout_lacks: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("stdout-lacks="))
                .unwrap_or_default()
                .to_owned(),
            run_json: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("run-json="))
                .unwrap_or_default()
                .to_owned(),
            page: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("page="))
                .unwrap_or("exec.html")
                .to_owned(),
            redirect: row.options.iter().any(|o| o == "redirect=1"),
            hops: row.options.iter().any(|o| o == "hops=1"),
            left: row.options.iter().any(|o| o == "left=1"),
            elisions: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("elisions="))
                .map(|pairs| {
                    pairs
                        .split(',')
                        .filter_map(|pair| pair.split_once(':'))
                        .filter_map(|(key, count)| {
                            count.parse::<i64>().ok().map(|c| (key.to_owned(), c))
                        })
                        .collect()
                })
                .unwrap_or_default(),
            limits: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("limits="))
                .map(|limits| {
                    limits
                        .split(',')
                        .map(|limit| limit.replace('~', " "))
                        .collect()
                })
                .unwrap_or_default(),
            serves: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("serves="))
                .and_then(|count| count.parse::<usize>().ok()),
            meters: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("meters="))
                .map(str::to_owned),
            captures: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("captures="))
                .and_then(|count| count.parse::<i64>().ok()),
            runs_dir_first: row.options.iter().any(|o| o == "runs-dir-first"),
            args: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("args="))
                .map(|args| args.split(',').map(str::to_owned).collect())
                .unwrap_or_default(),
            envs: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("env="))
                .map(|env| {
                    env.split_whitespace()
                        .filter_map(|pair| pair.split_once(':'))
                        .map(|(name, value)| {
                            let value = value.replace("%20", " ").replace("%0A", "\n");
                            (name.to_owned(), value.replace("%09", "\t"))
                        })
                        .collect()
                })
                .unwrap_or_default(),
            cells: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("cells="))
                .and_then(|count| count.parse::<i64>().ok()),
            cells_skipped: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("cells-skipped="))
                .and_then(|count| count.parse::<i64>().ok()),
            secret: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("secret="))
                .map(|values| {
                    values
                        .split(',')
                        .map(|value| value.replace('~', " "))
                        .collect()
                })
                .unwrap_or_default(),
            tree_secret: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("tree-secret="))
                .map(|values| {
                    values
                        .split(',')
                        .map(|value| value.replace("%20", " "))
                        .collect()
                })
                .unwrap_or_default(),
            tmpfs: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("tmpfs="))
                .and_then(|mib| mib.parse::<u64>().ok()),
            skip_record: row.options.iter().any(|o| o == "skip-record"),
            seed: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("seed="))
                .map(str::to_owned),
            newer_marker: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("newer-marker="))
                .map(str::to_owned),
            tls: row.options.iter().any(|o| o == "tls=1"),
            mtls: row.options.iter().any(|o| o == "mtls=1"),
            concurrent_mtls: row.options.iter().any(|o| o == "concurrent-mtls=1"),
            ext_force: row.options.iter().any(|o| o == "ext-force=1"),
            scratch_root: row.options.iter().any(|o| o == "root=scratch"),
            certs: row.options.iter().any(|o| o == "certs=1"),
            shell_stub: row.options.iter().any(|o| o == "shell-stub=1"),
            broken_stub: row.options.iter().any(|o| o == "broken-stub=1"),
            signal: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("signal="))
                .map(str::to_owned)
                .unwrap_or_default(),
            statuses: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("statuses="))
                .map(|list| list.split(',').map(str::to_owned).collect())
                .unwrap_or_default(),
            events: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("events="))
                .map(|list| list.split(',').map(str::to_owned).collect())
                .unwrap_or_default(),
            step_nodes: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("step-nodes="))
                .map(|list| list.split(',').map(str::to_owned).collect()),
            overflow: row.options.iter().any(|o| o == "overflow=1"),
            hold: row.options.iter().any(|o| o == "hold=1"),
            status_after: row.options.iter().any(|o| o == "status-after=released"),
            records: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("records="))
                .map(|list| list.split(',').map(str::to_owned).collect())
                .unwrap_or_default(),
            profiles_clean: row.options.iter().any(|o| o == "profiles-clean=1"),
            providers: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("providers="))
                .map(str::to_owned)
                .unwrap_or_default(),
            providers_env: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("providers-env="))
                .map(str::to_owned)
                .unwrap_or_default(),
            providers_root: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("providers-root="))
                .map(str::to_owned)
                .unwrap_or_default(),
            provide: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("provide="))
                .map(str::to_owned)
                .unwrap_or_default(),
            cancel: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("cancel="))
                .map(str::to_owned)
                .unwrap_or_default(),
            cancel_on: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("cancel_on="))
                .map(str::to_owned)
                .unwrap_or_default(),
            prompt_ms: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("prompt_ms="))
                .and_then(|ms| ms.parse::<u64>().ok()),
            map_host: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("map-host="))
                .map(str::to_owned),
            hosts_unchanged: row.options.iter().any(|o| o == "hosts-unchanged=1"),
            secure_page: row.options.iter().any(|o| o == "secure-page=1"),
            tls_host: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("tls-host="))
                .map(str::to_owned),
            foreign_host: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("foreign-host="))
                .map(str::to_owned),
            serve_healthy: row.options.iter().any(|o| o == "serve-healthy=1"),
            har: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("har="))
                .and_then(|count| count.parse::<i64>().ok()),
            browser_log: row.options.iter().any(|o| o == "browser-log=1"),
            har_has: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("har-has="))
                .map(|values| values.split(',').map(|v| v.replace("%20", " ")).collect())
                .unwrap_or_default(),
            browser_log_has: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("browser-log-has="))
                .map(|values| {
                    values
                        .split(',')
                        .map(|value| value.replace("%20", " "))
                        .collect()
                })
                .unwrap_or_default(),
            audits: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("audits="))
                .map(|counts| {
                    counts
                        .split(',')
                        .filter(|count| !count.is_empty())
                        .map(|count| count.parse::<usize>().unwrap_or(usize::MAX))
                        .collect()
                }),
            bodies: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("bodies="))
                .map(|sizes| {
                    sizes
                        .split(',')
                        .filter(|size| !size.is_empty())
                        .map(|size| size.parse::<usize>().unwrap_or(usize::MAX))
                        .collect()
                }),
            gen_page: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("gen-page="))
                .and_then(|spec| spec.split_once(':'))
                .and_then(|(name, size)| Some((name.to_owned(), size.parse::<usize>().ok()?))),
            capture_files: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("capture-files="))
                .map(|rels| {
                    rels.split(',')
                        .filter(|rel| !rel.is_empty())
                        .map(str::to_owned)
                        .collect()
                }),
            capture_min: split_pairs(&row.options, "capture-min=", ':'),
            capture_has: split_pairs(&row.options, "capture-has=", '~'),
            capture_lacks: split_pairs(&row.options, "capture-lacks=", '~'),
            capture_starts: split_pairs(&row.options, "capture-starts=", '~'),
            capture_golden: split_pairs(&row.options, "capture-golden=", '~'),
            capture_manifest: split_pairs(&row.options, "capture-manifest=", ':'),
            download_meta: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("download-meta="))
                .map(str::to_owned),
            result_max: row
                .options
                .iter()
                .find_map(|o| o.strip_prefix("result-max="))
                .and_then(|n| n.parse::<usize>().ok()),
        };
        let driven = drive(&row.name, &case, &light, &binary, &fixtures);
        report.check(&row.name, driven);
    }
    report.check(
        "reachability witnesses",
        if only.is_empty() {
            witness_ledger(&fixtures, &witnesses)
        } else {
            Ok(())
        }
        .map(|()| Verdict::Pass),
    );
    report.finish()
}

/// Every `witness=` case pins the reachability ledger: the exit row it
/// witnesses must be `binary` there, naming this case as its drive
/// witness, so a reachable row cannot be demoted unnoticed.
fn witness_ledger(fixtures: &Path, witnesses: &[(String, String)]) -> Result<(), String> {
    if witnesses.is_empty() {
        return Err("no case carries witness=; the exit rows have no drive proof".to_owned());
    }
    let ledger = fixtures
        .parent()
        .ok_or("the fixtures path names no parent")?
        .join("report")
        .join("reachability.txt");
    let text = fs::read_to_string(&ledger).map_err(|e| format!("{}: {e}", ledger.display()))?;
    for (case, row) in witnesses {
        let pinned = format!("drive={case}");
        let found = text.lines().any(|line| {
            let mut words = line.split_whitespace();
            words.next() == Some(&format!("row={row}"))
                && words.next() == Some("binary")
                && words.any(|word| word == pinned)
        });
        if !found {
            return Err(format!(
                "reachability.txt lists row={row} without `binary drive={case}`"
            ));
        }
    }
    Ok(())
}

/// One manifest row: a case and its options.
struct Row {
    name: String,
    options: Vec<String>,
}

fn manifest(path: &Path) -> Result<Vec<Row>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut words = line.split_whitespace();
        let Some(name) = words.next() else { continue };
        rows.push(Row {
            name: name.to_owned(),
            options: words.map(str::to_owned).collect(),
        });
    }
    Ok(rows)
}

/// One case as the manifest named it.
struct Case {
    class: bool,
    mode: String,
    /// The exec document's name, `exec-<doc>.kdl`.
    doc: String,
    /// The exit code an exec case expects.
    exit: Option<i32>,
    /// Codes the stderr of an exec case must name.
    codes: Vec<String>,
    /// The output encoding an exec case runs with.
    format: String,
    /// One word the stderr of any case must also carry.
    stderr_has: String,
    /// One word the stdout of any case must also carry.
    stdout_has: String,
    /// A token stdout must never carry.
    stdout_lacks: String,
    /// A substring the run's `run.json` must carry.
    run_json: String,
    /// The fixture page an exec case serves, `{{BASE}}`'s root.
    page: String,
    /// Serve the form-POST redirect pair instead of a static page.
    redirect: bool,
    /// Serve the page with the two `allow-hosts` hops beside it.
    hops: bool,
    /// Browser trees of earlier runs stand beside the run's own: what a
    /// killed one left goes, a living one's and one without a lock stay.
    left: bool,
    /// Elision counts the summary must record, `key:count` pairs.
    elisions: Vec<(String, i64)>,
    /// Limitation spellings the summary must declare.
    limits: Vec<String>,
    /// How many `serve` records an exec case expects in run.json.
    serves: Option<usize>,
    /// The meters the run must report: `net:REQUESTS:BYTES_IN` (the
    /// browser's count exact, its bytes in within 5%), `http:REQUESTS:
    /// BYTES_MIN` (the `http` step's own client) or `light` (no
    /// counter declared).
    meters: Option<String>,
    /// The document declares `purpose extract`: the summary's
    /// `captures_executed` must be exactly this many, run.json must say
    /// so and name the purpose, and a passing run needs one of them in
    /// place of an executed check.
    captures: Option<i64>,
    /// Every serve record must carry a command and the first-healthy
    /// duration its health wait recorded.
    serve_healthy: bool,
    /// The `har` header's capture: how many entries `net/har.har` must
    /// hold, every entry a request with a url and a response status.
    har: Option<i64>,
    /// `har-has=TEXT,…` (`%20` for a space): an entry each, in this
    /// order, as `STATUS PATH [HEADER=VALUE]…` over the answer's status,
    /// the request's path and both messages' headers.
    har_has: Vec<String>,
    /// `browser-log=1`: the run tree holds `logs/browser.log`, declared
    /// in `run.json` with the digest and length it holds.
    browser_log: bool,
    /// `browser-log-has=TEXT,…` (`%20` for a space): text the landed
    /// browser log must hold.
    browser_log_has: Vec<String>,
    /// The `axe` record files: the violation count of each
    /// `audits/axe-NNNN.json`, in step order, every file declared as an
    /// `axe` artifact by its step with the digest it holds; empty
    /// (`audits=`) demands that no record file landed.
    audits: Option<Vec<usize>>,
    /// The `http` bodies saved with `save-body=#true`: the byte length of
    /// each `net/http-NNNN.body`, in step order, every file declared as
    /// an `http-body` artifact with the digest it holds; empty
    /// (`bodies=`) demands that no body file landed.
    bodies: Option<Vec<usize>>,
    /// A page the harness generates into the scratch site (`root=scratch`
    /// cases): `NAME:BYTES`, a valid HTML document padded to that size,
    /// so no multi-megabyte fixture is committed.
    gen_page: Option<(String, usize)>,
    /// The saved capture files (`captures/NNNN-name.ext`) the run tree
    /// must hold, exactly; each must be declared in `captures.ndjson`
    /// with the sha256 and byte length of the file. Empty
    /// (`capture-files=`) demands that none landed.
    capture_files: Option<Vec<String>>,
    /// `REL:N`: the saved file is at least N bytes.
    capture_min: Vec<(String, String)>,
    /// `REL~TEXT`: the saved file holds TEXT.
    capture_has: Vec<(String, String)>,
    /// `REL~TEXT`: the saved file does not hold TEXT.
    capture_lacks: Vec<(String, String)>,
    /// `REL~TEXT`: the saved file starts with TEXT.
    capture_starts: Vec<(String, String)>,
    /// `REL~NAME`: the saved file equals `drive/golden/NAME` byte for byte.
    capture_golden: Vec<(String, String)>,
    /// `NAME:saved` or `NAME:inline`: how `captures.ndjson` lists the
    /// capture of that name.
    capture_manifest: Vec<(String, String)>,
    /// `full` or `light`: every `download` artifact carries its sha256,
    /// byte length and url; the suggested name is the page's on full
    /// and null on light, which has no download events.
    download_meta: Option<String>,
    /// `result.json` stays under this many bytes, and no step's
    /// `observed` preview reaches 1 KiB.
    result_max: Option<usize>,
    /// Extra `run` arguments the case passes verbatim.
    args: Vec<String>,
    /// `--runs-dir` stands before the verb.
    runs_dir_first: bool,
    /// Environment the case sets for the run, `NAME:VALUE` pairs.
    envs: Vec<(String, String)>,
    /// How many matrix cells the summary must record.
    cells: Option<i64>,
    /// How many of them the summary must declare skipped.
    cells_skipped: Option<i64>,
    /// Values no byte of any output or run-tree file may hold.
    secret: Vec<String>,
    /// Values no byte of the run tree may hold, though the wire already
    /// sent them: a secret a later command binds against an earlier
    /// command's recorded events (a session case).
    tree_secret: Vec<String>,
    /// A tmpfs size, in MiB, the run tree sits on: a write that does
    /// not fit fails on real i/o, the truncated file staying behind.
    tmpfs: Option<u64>,
    /// Skip the run-tree checks: a case whose failure is that the run
    /// tree itself could not be written judges only its exit and code.
    skip_record: bool,
    /// A document run to seed state before the judged run; it must
    /// exit 0.
    seed: Option<String>,
    /// Rewrite this persistent profile's version marker to a newer
    /// browser between the seed and the judged run.
    newer_marker: Option<String>,
    /// Serve one self-signed TLS origin the doc reaches as `{{TLS}}`.
    tls: bool,
    /// The TLS origin also demands and verifies a client certificate
    /// the run's policy selects; the case audits `/etc` around it.
    mtls: bool,
    /// Hold the install's policy lock from the harness while the judged
    /// run is made, and judge its `mtls-install-busy` refusal.
    concurrent_mtls: bool,
    /// Pack the committed extension into a CRX, serve its update
    /// manifest over plain http, and reach both as `{{EXTID}}` and
    /// `{{EXTURL}}`.
    ext_force: bool,
    /// Run with the case's scratch as the document root, holding the
    /// extension tree and certificate material its documents name.
    scratch_root: bool,
    /// Generate a client certificate, key and CA under `certs/`.
    certs: bool,
    /// Pass an executable stub named like a headless-shell build as
    /// the browser override.
    shell_stub: bool,
    /// Pass an executable stub that resolves and exits 1 at launch, so
    /// the run's own launch fails by name.
    broken_stub: bool,
    /// The signal an exec-signal case delivers mid-drive, INT or TERM.
    signal: String,
    /// The profile tree under the state home must hold nothing once
    /// the run is over.
    profiles_clean: bool,
    /// The `result` statuses a session case expects, in order.
    statuses: Vec<String>,
    /// The event types a session case expects, in order.
    events: Vec<String>,
    /// The node of every `step` event a session case streams, exactly
    /// and in order: what the level admitted onto the wire.
    step_nodes: Option<Vec<String>>,
    /// Feed one line past the session's 16 MiB cap before the input
    /// ends, and expect the `input-too-large` exit.
    overflow: bool,
    /// A session row whose stdin stays open once the stream is fed: the
    /// session must end itself (`idle_timeout_ms`, the deadline).
    hold: bool,
    /// A session row whose grant `webprobe status` must no longer list
    /// once the session has exited.
    status_after: bool,
    /// Step records an exec case must hold, `suffix|status[|observed]`
    /// each: exactly one record whose path ends in `/<suffix>`, with
    /// that status and, when named, that observed text (`~` spells a
    /// space).
    records: Vec<String>,
    /// A committed provider manifest, `tests/fixtures/providers/<name>`,
    /// passed as `--providers`.
    providers: String,
    /// The same manifest, passed as `$WEBPROBE_PROVIDERS`.
    providers_env: String,
    /// The same manifest, copied to the scratch root as
    /// `webprobe-providers.kdl` with the fixture scripts beside it, and
    /// the run rooted there: the root-default discovery leg.
    providers_root: String,
    /// The JSON value a session case answers every `provider_call`
    /// with: the harness responds mid-stream, as a client would.
    provide: String,
    /// The command id a session case cancels: once the wire accepts
    /// that command, the harness writes the cancel mid-run, as a
    /// client cancelling an overlong wait would.
    cancel: String,
    /// The wire event of the cancelled command that releases the cancel
    /// (`cancel_on=provider_call`); empty means its `accepted` plus a
    /// short delay. A case whose wait only starts after a real
    /// browser's navigation cannot rely on a delay to land in it.
    cancel_on: String,
    /// The bound, in ms, the interrupted result's duration must not
    /// exceed: promptness against the cancelled wait's own timeout.
    prompt_ms: Option<u64>,
    /// The hostname an exec case maps onto its page with `--map-host`,
    /// `HOST=127.0.0.1:<page port>`, and that run.json must record
    /// exactly; `none` passes no rule and demands no record.
    map_host: Option<String>,
    /// `/etc/hosts` must hold the same bytes, or stay absent, across
    /// the run.
    hosts_unchanged: bool,
    /// Serve the secure-cookie origin instead of a static page: its
    /// page sets `__Secure-x=1; Secure; Domain=.app.example.test`, and
    /// its form's POST answers with the `Origin` and `Cookie` it got.
    secure_page: bool,
    /// The hostname an exec case reaches over https through the run's
    /// TLS front: `--map-host HOST=127.0.0.1:<page port>` and
    /// `--tls-host HOST`, judged against run.json's `tls` record, the
    /// launch's pin and the certificates the run tree keeps.
    tls_host: Option<String>,
    /// A second hostname mapped, without `--tls-host`, onto the case's
    /// self-signed TLS origin (`tls=1`): a certificate the run never
    /// pinned.
    foreign_host: Option<String>,
}

fn drive(
    name: &str,
    case: &Case,
    light: &str,
    binary: &str,
    fixtures: &Path,
) -> Result<Verdict, String> {
    let tag = match case.class {
        true => format!("{}-full", case.mode),
        false => case.mode.clone(),
    };
    let dir = scratch(&tag)?;
    if case.mode == "unknown-light" {
        let verdict = unknown_light(binary, fixtures, &dir, &case.stderr_has);
        let _ = fs::remove_dir_all(&dir);
        return verdict;
    }
    let result = match case.mode.as_str() {
        "exec" => exec_case(binary, light, fixtures, &dir, case, name),
        "diff" => diff_case(binary, light, fixtures, &dir, case, name),
        "exec-signal" => exec_signal(binary, light, fixtures, &dir, case, name),
        "exec-crash" => exec_crash(binary, light, fixtures, &dir, case, name),
        "exec-lease-timeout" => exec_lease_timeout(binary, light, fixtures, &dir, case, name),
        "session" => session_case(binary, light, fixtures, &dir, case, name),
        "ax-cost" => ax_cost(fixtures, &dir, name),
        "serve" => serve_journey(binary, fixtures, &dir),
        "serve-occupied" => serve_occupied(binary, fixtures, &dir),
        "serve-readiness" => serve_readiness(binary, fixtures, &dir),
        mode => {
            let browser = browser(case.class, light)?;
            match mode {
                "journey" => journey(&browser, fixtures, &dir),
                "sigstop" => sigstop(&browser, &dir),
                "serve-ports" => serve_ports(&browser, &dir),
                "crashed-mid-connect" => crashed_mid_connect(&browser, &dir),
                "crashed-mid-run" => crashed_mid_run(&browser, fixtures, &dir),
                // The challenge pass on a real chromium, the vendor a
                // stub on loopback (solver.rs).
                "solver-clear" => solver::clear_page(&browser, &dir),
                "solver-passed" => solver::challenge_passed(&browser, &dir),
                "solver-asking" => solver::challenge_asking(&browser, &dir),
                "solver-no-key" => solver::no_key(&browser, &dir),
                "solver-webdriver" => solver::webdriver_marker(&browser, &dir),
                // A chromium the case starts itself, played as a
                // person's (attach.rs).
                "attach-run" => attach::run(binary, &browser, &dir),
                "attach-file-slow" => attach::file_slow(binary, &browser, &dir),
                "attach-files-late" => attach::files_late(binary, &browser, &dir),
                "attach-files" => attach::files(binary, &browser, &dir),
                "attach-cookie-names" => attach::cookie_names(binary, &browser, &dir),
                "attach-signal" => attach::interrupted(binary, &browser, &dir),
                "attach-session" => attach::session(binary, &browser, &dir),
                "attach-front" => attach::front(binary, &browser, &dir),
                "attach-frames" => attach::frames(binary, &browser, &dir),
                "attach-left" => attach::left(binary, &browser, &dir),
                "attach-gone" => attach::gone(binary, &browser, &dir),
                "attach-refused" => attach::refused(binary, &browser, &dir),
                other => Err(format!("unknown mode {other:?}")),
            }
        }
    };
    let _ = fs::remove_dir_all(&dir);
    result.map(|()| Verdict::Pass)
}

/// The browser a case drives: the managed install for the full class
/// and, unless `--light` named an override, for the light class too.
fn browser(full: bool, light: &str) -> Result<Browser, String> {
    if full {
        let (binary, version) = managed("chromium")?;
        return Ok(Browser {
            binary,
            class: Class::Full,
            version: Some(version),
        });
    }
    let (binary, version) = if light.is_empty() {
        managed("lightpanda")?
    } else {
        let binary = PathBuf::from(light);
        if !binary.is_file() {
            return Err(format!("{} is not a file; pass --light", light));
        }
        (binary, String::new())
    };
    Ok(Browser {
        binary,
        class: Class::Light,
        version: (!version.is_empty()).then_some(version),
    })
}

/// A managed install's binary and version through its `current`
/// symlink; a missing install is a loud failure.
fn managed(kind: &str) -> Result<(PathBuf, String), String> {
    let root = browsers_home()?;
    let current = root.join(kind).join("current");
    let info = fs::read_to_string(current.join("INSTALL_INFO"))
        .map_err(|e| format!("{}: {e}", current.join("INSTALL_INFO").display()))?;
    let info: Value =
        serde_json::from_str(&info).map_err(|e| format!("{}: {e}", current.display()))?;
    let name = info
        .get("binary")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{} names no binary", current.display()))?;
    let version = info
        .get("version")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{} names no version", current.display()))?;
    let binary = current.join(name);
    match binary.is_file() {
        true => Ok((binary, version.to_owned())),
        false => Err(format!("{} is not a file", binary.display())),
    }
}

/// The root the managed installs live under, as a run resolves it.
fn browsers_home() -> Result<PathBuf, String> {
    if let Some(home) = std::env::var_os("WEBPROBE_BROWSERS_HOME") {
        return Ok(PathBuf::from(home));
    }
    let base = match std::env::var_os("XDG_DATA_HOME") {
        Some(dir) if Path::new(&dir).is_absolute() => PathBuf::from(dir),
        _ => {
            PathBuf::from(std::env::var_os("HOME").ok_or("neither HOME nor XDG_DATA_HOME is set")?)
                .join(".local")
                .join("share")
        }
    };
    Ok(base.join("webprobe").join("browsers"))
}

/// A fresh scratch directory for one case.
fn scratch(name: &str) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("webprobe-drive-{name}-{}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

/// A granted lease with a scope, in `dir`'s own ledger.
fn granted(dir: &Path, class: Class) -> Result<(webprobe_lease::Grant<'static>, PathBuf), String> {
    let ledger: &'static webprobe_lease::Ledger = Box::leak(Box::new(
        locate_with(
            &Candidates::with_override(dir.join("ledger").to_string_lossy().into_owned()),
            &StatfsProbe,
        )
        .map_err(|e| e.to_string())?,
    ));
    let parent: Parent = ledger
        .parent_slice(&Source::host())
        .map_err(|e| e.to_string())?;
    let usage = fs::read_to_string(parent.cpu_stat()).map_err(|e| e.to_string())?;
    // `usage_usec` of the slice's `cpu.stat`, or on a cgroup v1 host its
    // `cpuacct.usage`, which counts nanoseconds.
    let usage = match &parent.legacy {
        Some(_) => usage
            .trim()
            .parse::<u64>()
            .map(|nanoseconds| (nanoseconds / 1000).to_string())
            .map_err(|e| e.to_string())?,
        None => usage
            .lines()
            .find_map(|l| l.strip_prefix("usage_usec "))
            .ok_or("no usage_usec")?
            .to_owned(),
    };
    let now = now_ms().map_err(|e| e.to_string())?;
    fs::write(
        ledger.root().join("usage-history"),
        format!(
            "{{\"schemaVersion\":1,\"at_ms\":{now},\"usage_usec\":{usage},\"ewma_millicores\":0}}\n"
        ),
    )
    .map_err(|e| e.to_string())?;
    let id = ledger.mint().map_err(|e| e.to_string())?;
    let (mib, millicores) = match class {
        Class::Light => (96, 250),
        _ => (1024, 500),
    };
    let request = Request::new(mib, millicores).ok_or("a zero request")?;
    let req = LeaseRequest::new(id, class, request, "drive", "/nonexistent/run")
        .with_wait_timeout_ms(2_000);
    let probes = Probes::new(Source::host(), parent.cpu_stat());
    let mut sink = |_: &webprobe_lease::Progress| {};
    let out = match ledger.request(req, probes, now, &mut sink) {
        Outcome::Queued(ticket) => ticket.wait(&mut sink),
        other => other,
    };
    let mut grant = match out {
        Outcome::Granted(grant) => grant,
        other => return Err(format!("the request ended {}", other.kind())),
    };
    let scope = grant
        .attach_scope(&parent)
        .map_err(|e| e.to_string())?
        .dir()
        .to_path_buf();
    Ok((grant, scope))
}

/// The staged browser home, 0o700, the caller's to remove.
fn home(dir: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    let home = dir.join("home");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&home)
        .map_err(|e| format!("{}: {e}", home.display()))?;
    Ok(home)
}

/// The identity a case's browser carries: the recorded version of a
/// managed install, or an override's `--version` line.
fn identity(grant: &webprobe_lease::Grant<'_>, browser: &Browser) -> Result<Identity, String> {
    let Some(version) = browser.version.as_deref() else {
        let cfg = LaunchConfig {
            binary: &browser.binary,
            class: browser.class,
            home: Path::new("/nonexistent"),
            user_data_dir: Path::new("/nonexistent"),
            extension: None,
            version: None,
            mounts: &[],
            host_map: &[],
            tls: None,
            proxy: None,
            output: None,
            automation_reported: false,
        };
        let line = webprobe_driver::launch::version_probe(grant, &cfg)
            .and_then(|probe| probe.line())
            .map_err(|e| format!("the identity probe: {e}"))?;
        return Ok(Identity::from_line(browser.class, &line));
    };
    Ok(Identity::of(browser.class, version))
}

/// Spawn and connect under `grant`; the identity from
/// [`identity`], the failure named.
fn connect(
    grant: &webprobe_lease::Grant<'_>,
    browser: &Browser,
    home: &Path,
) -> Result<Driver, DriverError> {
    let profile = home.join("profile");
    let cfg = LaunchConfig {
        binary: &browser.binary,
        class: browser.class,
        home,
        user_data_dir: &profile,
        extension: None,
        version: browser.version.as_deref(),
        mounts: &[],
        host_map: &[],
        tls: None,
        proxy: None,
        output: None,
        automation_reported: false,
    };
    let who = identity(grant, browser).map_err(DriverError::Protocol)?;
    webprobe_driver::launch::start(grant, &cfg).and_then(|spawned| spawned.connect(who))
}

/// Every pid in the scope runs in the scope's own cgroup; anything
/// else is a containment failure. Returns the pid count witnessed.
fn witnessed(grant: &webprobe_lease::Grant<'_>) -> Result<usize, String> {
    let scope = grant.scope().ok_or("the grant has no scope")?;
    let rel = scope.rel().to_owned();
    let pids = scope.pids().map_err(|e| e.to_string())?;
    for pid in &pids {
        // The scope's own witness reads either cgroup layout.
        let pid_u32 = u32::try_from(*pid).map_err(|e| format!("pid {pid}: {e}"))?;
        let placed = match scope.cgroup_of(pid_u32) {
            Ok(placed) => placed,
            // A pid that is gone by the read exited after the listing.
            Err(_) if exited(scope, *pid)? => continue,
            Err(error) => return Err(error.to_string()),
        };
        if placed != rel {
            // An exiting process leaves the scope for the root cgroup
            // before it leaves the listing: under load a teardown's
            // helper can be listed and then read at the root. Only a
            // live process outside the scope is a containment failure.
            if exited(scope, *pid)? {
                continue;
            }
            return Err(format!("pid {pid} runs outside {rel}, in {placed}"));
        }
    }
    Ok(pids.len())
}

/// Whether `pid` has left the scope's listing or is exiting: gone from
/// /proc, a zombie, or flagged `PF_EXITING` (a process past
/// `cgroup_exit` reads every hierarchy at the root while it still runs
/// its last instructions, reparented and with no memory map).
fn exited(scope: &webprobe_lease::Scope, pid: i32) -> Result<bool, String> {
    const PF_EXITING: u64 = 0x4;
    if !scope.pids().map_err(|e| e.to_string())?.contains(&pid) {
        return Ok(true);
    }
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return Ok(true);
    };
    // The fields follow the parenthesised command, which may hold
    // spaces: state, ppid, pgrp, session, tty, tpgid, flags.
    let Some((_, rest)) = stat.rsplit_once(") ") else {
        return Ok(false);
    };
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let zombie = matches!(fields.first(), Some(&("Z" | "X" | "x")));
    let exiting = fields
        .get(6)
        .and_then(|flags| flags.parse::<u64>().ok())
        .is_some_and(|flags| flags & PF_EXITING != 0);
    Ok(zombie || exiting)
}

/// The loopback page a journey navigates to, served until dropped.
struct Page {
    url: String,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Page {
    fn serve(path: &Path) -> Result<Self, String> {
        let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let listener =
            TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("a loopback port: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("the port: {e}"))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("the listener: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: \
                             {}\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        );
                        let mut stream = stream;
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(&bytes);
                        let _ = stream.flush();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            url: format!("http://127.0.0.1:{port}/"),
            stop,
            thread: Some(thread),
        })
    }

    /// The page on every path but two hops, which the `allow-hosts`
    /// rows follow: `/hop-host` answers a 302 to the other loopback
    /// spelling (another host on the same port) and `/hop-private` a 302
    /// to a private address. A request that carries the cookie `turn`
    /// turns the page: `error` answers a 500 with a body, `drop` closes
    /// the connection unanswered, `sign-in` a 302 to `/sign-in` on the
    /// same host and `hop` is the first hop, so a history step finds another answer than the `goto` before it.
    /// `/hits` lists what was asked for under `/hit/`, which only the
    /// server can tell. Each
    /// connection's request head is read, so this server is the hop
    /// rows' alone.
    fn serve_hops(path: &Path) -> Result<Self, String> {
        let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let listener =
            TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("a loopback port: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("the port: {e}"))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("the listener: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            let mut spent = false;
            let mut hits: Vec<String> = Vec::new();
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut stream = stream;
                        let mut chunk = [0u8; 2048];
                        // Closed with its request unread, a connection is
                        // reset.
                        let seen = stream.peek(&mut chunk).unwrap_or(0);
                        if chunk[..seen].starts_with(b"GET /reset ") {
                            continue;
                        }
                        let read = stream.read(&mut chunk).unwrap_or(0);
                        let line = String::from_utf8_lossy(&chunk[..read]);
                        let target = line.split_whitespace().nth(1).unwrap_or_default();
                        if let Some(hit) = target.strip_prefix("/hit/") {
                            hits.push(hit.to_owned());
                        }
                        let listed = format!("<p id=\"hits\">hits: {}</p>", hits.join(" "));
                        let body: &[u8] = if target == "/hits" {
                            listed.as_bytes()
                        } else {
                            &bytes
                        };
                        let turned = |to: &str| line.contains(&format!("turn={to}"));
                        if turned("drop") {
                            continue;
                        }
                        // A file whose server pauses, and one it never
                        // sends whole.
                        if let "/paused.bin" | "/cut.bin" = target {
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                                  Content-Length: 8\r\nConnection: close\r\n\r\nabc",
                            );
                            let _ = stream.flush();
                            thread::sleep(Duration::from_millis(1200));
                            if target == "/paused.bin" {
                                let _ = stream.write_all(b"defgh");
                            }
                            continue;
                        }
                        // A page the server never sends whole.
                        if target == "/cut" {
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                                  Content-Length: 9000\r\nConnection: close\r\n\r\n\
                                  <title>cut</title>",
                            );
                            continue;
                        }
                        // A part of a page that takes its time, while the
                        // rest is served.
                        if let Some(ms) = target.strip_prefix("/pause/") {
                            let pause = Duration::from_millis(ms.parse().unwrap_or(0));
                            thread::spawn(move || {
                                thread::sleep(pause);
                                let _ = stream.write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\
                                      Connection: close\r\n\r\n",
                                );
                            });
                            continue;
                        }
                        // A page a click opens, slower than the next step.
                        if target.starts_with("/late") {
                            thread::sleep(Duration::from_millis(400));
                        }
                        let status = if turned("error") {
                            "500 Internal Server Error"
                        } else if target == "/once" && std::mem::replace(&mut spent, true) {
                            // A link that works once, as one to sign in.
                            "410 Gone"
                        } else if target == "/empty" {
                            "204 No Content"
                        } else if target == "/broken" {
                            "500 Internal Server Error"
                        } else if target == "/nowhere" {
                            // A redirect that names no address.
                            "302 Found"
                        } else {
                            "200 OK"
                        };
                        let hop = if target.starts_with("/hop-host") || turned("hop") {
                            Some(format!("http://localhost:{port}/landed"))
                        } else if target.starts_with("/hop-broken") {
                            Some("/broken".to_owned())
                        } else if target.starts_with("/hop-private") {
                            Some("http://10.255.255.1/landed".to_owned())
                        } else if turned("sign-in") && target != "/sign-in" {
                            Some("/sign-in".to_owned())
                        } else {
                            None
                        };
                        // The page as a file to save, and as a type no
                        // engine but chromium's shows.
                        let kind = if target.starts_with("/attached") {
                            "Content-Type: text/html\r\nContent-Disposition: attachment\r\n"
                        } else if target.starts_with("/vendor-type") {
                            "Content-Type: application/vnd.api+json\r\n"
                        } else {
                            "Content-Type: text/html\r\n"
                        };
                        let head = match &hop {
                            Some(to) => format!(
                                "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\
                                 Connection: close\r\n\r\n"
                            ),
                            None => format!(
                                "HTTP/1.1 {status}\r\n{kind}\
                                 Cache-Control: no-store\r\nContent-Length: {}\r\n\
                                 Connection: close\r\n\r\n",
                                body.len()
                            ),
                        };
                        let _ = stream.write_all(head.as_bytes());
                        if hop.is_none() {
                            let _ = stream.write_all(body);
                        }
                        let _ = stream.flush();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            url: format!("http://127.0.0.1:{port}/"),
            stop,
            thread: Some(thread),
        })
    }

    /// The form-POST redirect server: the fixture form page on every
    /// GET, and a 303 to the landing page for the form's POST, the
    /// answer held `COMMIT_DELAY` so a wait polling across the redirect
    /// observes the document replacement — the race the redirect rows
    /// pin.
    fn serve_redirect(form: &Path, done: &Path) -> Result<Self, String> {
        let form = fs::read(form).map_err(|e| format!("{}: {e}", form.display()))?;
        let done = fs::read(done).map_err(|e| format!("{}: {e}", done.display()))?;
        let listener =
            TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("a loopback port: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("the port: {e}"))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("the listener: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            use std::io::{ErrorKind, Read};
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                        let mut stream = stream;
                        let mut buffer = Vec::new();
                        let mut chunk = [0u8; 1024];
                        // The request head, to its blank line — the body
                        // that shares a read with it is kept, not lost.
                        let head_at = loop {
                            match stream.read(&mut chunk) {
                                Ok(0) => break None,
                                Ok(read) => {
                                    buffer.extend_from_slice(&chunk[..read]);
                                    if let Some(at) =
                                        buffer.windows(4).position(|window| window == b"\r\n\r\n")
                                    {
                                        break Some(at);
                                    }
                                    if buffer.len() > 64 * 1024 {
                                        break None;
                                    }
                                }
                                Err(error)
                                    if error.kind() == ErrorKind::WouldBlock
                                        || error.kind() == ErrorKind::TimedOut =>
                                {
                                    break None;
                                }
                                Err(_) => break None,
                            }
                        };
                        let head = String::from_utf8_lossy(&buffer).to_string();
                        let mut words = head.lines().next().unwrap_or_default().split_whitespace();
                        let (method, path) = (
                            words.next().unwrap_or_default(),
                            words.next().unwrap_or_default(),
                        );
                        if method == "POST" {
                            // The body the head's length names, drained so
                            // the answer cannot race an unread request;
                            // the bytes that shared the head's read count.
                            let len: usize = head
                                .lines()
                                .find_map(|line| {
                                    line.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .and_then(|value| value.trim().parse().ok())
                                })
                                .unwrap_or(0);
                            let seen = head_at
                                .map(|at| buffer.len().saturating_sub(at + 4))
                                .unwrap_or(0);
                            let mut body = vec![0u8; len.saturating_sub(seen)];
                            let mut drained = 0;
                            while drained < body.len() {
                                match stream.read(&mut body[drained..]) {
                                    Ok(0) => break,
                                    Ok(read) => drained += read,
                                    Err(_) => break,
                                }
                            }
                            thread::sleep(COMMIT_DELAY);
                            let _ = stream.write_all(
                                b"HTTP/1.1 303 See Other\r\nLocation: /done\r\n\
                                 Content-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            let _ = stream.flush();
                        } else {
                            let bytes = if path.starts_with("/done") {
                                &done
                            } else {
                                &form
                            };
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len()
                            );
                            let _ = stream.write_all(head.as_bytes());
                            let _ = stream.write_all(bytes);
                            let _ = stream.flush();
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            url: format!("http://127.0.0.1:{port}/"),
            stop,
            thread: Some(thread),
        })
    }
}

/// The cookie the secure-cookie origin sets: a `__Secure-` prefix,
/// `Secure`, and the parent domain, which a browser keeps only from an
/// https origin under that domain.
const SECURE_COOKIE: &str = "__Secure-x=1; Secure; Path=/; Domain=.app.example.test";

impl Page {
    /// The secure-cookie origin, plain HTTP on loopback: every GET
    /// answers a form page and sets [`SECURE_COOKIE`]; the form's POST
    /// answers with the `Origin` and `Cookie` headers it arrived with,
    /// 200 when they are the port-less https origin and the cookie,
    /// 403 otherwise. Each page asks the browser to report on its network
    /// to `/report`, and `/reports` answers how often it did.
    fn serve_secure() -> Result<Self, String> {
        let listener =
            TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("a loopback port: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("the port: {e}"))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("the listener: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            let mut reports = 0;
            while !flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        answer_secure(stream, &mut reports);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            url: format!("http://127.0.0.1:{port}/"),
            stop,
            thread: Some(thread),
        })
    }
}

/// One request to the secure-cookie origin, answered and closed.
fn answer_secure(mut stream: TcpStream, reports: &mut usize) {
    use std::io::Read;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_at = loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(read) => {
                buffer.extend_from_slice(&chunk[..read]);
                if let Some(at) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                    break at;
                }
                if buffer.len() > 64 * 1024 {
                    return;
                }
            }
        }
    };
    let head = String::from_utf8_lossy(&buffer[..head_at]).to_string();
    let header = |name: &str| {
        head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    };
    let method = head
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned();
    let path = head.split_whitespace().nth(1).unwrap_or_default();
    *reports += usize::from(path == "/report");
    let (status, extra, body) = if path == "/reports" {
        ("200 OK", String::new(), format!("{reports} came"))
    } else if method == "POST" {
        // The form body, drained so the answer never races it.
        let len: usize = header("content-length")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let mut seen = buffer.len().saturating_sub(head_at + 4);
        while seen < len {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => seen += read,
            }
        }
        let origin = header("origin").unwrap_or_else(|| "none".to_owned());
        let cookie = header("cookie").unwrap_or_else(|| "none".to_owned());
        let accepted = origin == "https://login.app.example.test"
            && cookie.split("; ").any(|pair| pair == "__Secure-x=1");
        let body = format!(
            "<!doctype html><html><head><title>checked</title></head><body>\
             <p data-testid=\"origin\">{origin}</p><p data-testid=\"cookie\">{cookie}</p>\
             <p data-testid=\"verdict\">{}</p></body></html>",
            if accepted { "accepted" } else { "refused" }
        );
        let status = if accepted { "200 OK" } else { "403 Forbidden" };
        (status, String::new(), body)
    } else {
        let body = "<!doctype html><html><head><title>sign in</title></head><body>\
                    <form method=\"post\" action=\"/check\"><input type=\"hidden\" name=\"a\" \
                    value=\"b\"><button type=\"submit\">Check</button></form></body></html>"
            .to_owned();
        let extra = format!(
            "Set-Cookie: {SECURE_COOKIE}\r\n\
             Report-To: {{\"group\":\"n\",\"max_age\":1000,\"endpoints\":[{{\"url\":\
             \"https://login.app.example.test/report\"}}]}}\r\n\
             NEL: {{\"report_to\":\"n\",\"max_age\":1000,\"success_fraction\":1.0}}\r\n"
        );
        ("200 OK", extra, body)
    };
    let answer = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{extra}Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(answer.as_bytes());
    let _ = stream.flush();
}

impl Drop for Page {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The page a case serves: one static fixture, or the form-POST
/// redirect pair the `redirect=1` rows exercise.
fn served(fixtures: &Path, case: &Case) -> Result<Page, String> {
    if case.secure_page {
        return Page::serve_secure();
    }
    if case.hops {
        return Page::serve_hops(&fixtures.join(&case.page));
    }
    if case.redirect {
        return Page::serve_redirect(
            &fixtures.join("redirect.html"),
            &fixtures.join("redirect-done.html"),
        );
    }
    Page::serve(&fixtures.join(&case.page))
}

/// `/usr/bin/pgrep` as the second instrument: nothing may match.
fn no_processes(pattern: &str) -> Result<(), String> {
    let out = Command::new("/usr/bin/pgrep")
        .arg("-f")
        .arg(pattern)
        .output()
        .map_err(|e| format!("pgrep: {e}"))?;
    match out.status.code() {
        Some(1) => Ok(()),
        Some(0) => Err(format!(
            "processes still match {pattern:?}: {}",
            String::from_utf8_lossy(&out.stdout).trim()
        )),
        code => Err(format!("pgrep -f {pattern:?} exited {code:?}")),
    }
}

/// The pgrep pattern for a run's serve leftovers: the webprobe binary
/// re-executed as its serve child.
fn serve_pattern(binary: &str) -> String {
    format!("{} __serve", binary)
}

/// The serve child a placed handle runs, watched the way the drive
/// cases watch a browser: place under a live grant, gate, judge, stop,
/// then leave nothing behind.
fn serve_start(
    grant: &webprobe_lease::Grant<'_>,
    binary: &str,
    site: &Path,
    csp: Option<&str>,
) -> Result<webprobe_ext::serve::Handle, String> {
    let spec = webprobe_ext::serve::Spec {
        dir: site.to_path_buf(),
        command: None,
        health: None,
        name: "site".to_owned(),
        csp: csp.map(str::to_owned),
    };
    let pending =
        webprobe_ext::serve::place(grant, Path::new(binary), &spec).map_err(|e| e.to_string())?;
    pending
        .ready(Duration::from_secs(5))
        .map_err(|e| e.to_string())
}

/// The `Content-Security-Policy` code rows: every serve code keeps its
/// spelling and exits through the infra row 4.
fn serve_codes_are_exit_row() -> Result<(), String> {
    use webprobe_report::{Code, Exit};
    let rows = [
        (Code::ServePortOccupied, "serve-port-occupied"),
        (Code::ServeReadinessExpired, "serve-readiness-expired"),
        (Code::ServeExited, "serve-exited"),
        (Code::ServePortLingering, "serve-port-lingering"),
    ];
    for (code, spelling) in rows {
        if code.spelling() != spelling {
            return Err(format!("the serve code lost its spelling {spelling:?}"));
        }
        if code.class() != Exit::Infra || Exit::Infra.code() != 4 {
            return Err(format!(
                "{spelling} exits through {}, not the infra row 4",
                code.class().code()
            ));
        }
    }
    Ok(())
}

/// One HTTP fetch over the loopback port, its full response text.
fn fetch(port: u16, path: &str) -> Result<String, String> {
    use std::io::{Read, Write};
    let mut stream =
        TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("fetch {path}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: site.localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("fetch {path}: {e}"))?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|e| format!("fetch {path}: {e}"))?;
    Ok(response)
}

/// Whether the response carries a `Content-Security-Policy` header.
fn csp_header(response: &str) -> Option<String> {
    response.lines().find_map(|line| {
        line.to_ascii_lowercase()
            .starts_with("content-security-policy:")
            .then(|| line.to_owned())
    })
}

/// A nothing-accepts check: the port must refuse on both loopbacks.
fn port_refused(port: u16) -> Result<(), String> {
    for address in [
        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
        std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
    ] {
        if TcpStream::connect_timeout(&address, Duration::from_millis(250)).is_ok() {
            return Err(format!("{address} still accepts after the serve stopped"));
        }
    }
    Ok(())
}

/// The serve journey: the derivation's origin is a `*.localhost` port
/// below the ephemeral window, the child sits in the grant's scope, a
/// configured CSP rides every response and the default carries none,
/// the stop frees the port, and the release empties the scope.
fn serve_journey(binary: &str, fixtures: &Path, dir: &Path) -> Result<(), String> {
    if binary.is_empty() {
        return Err("pass --binary <webprobe>; the case runs it as the serve child".to_owned());
    }
    let site = fixtures.join("site");
    let (grant, scope) = granted(dir, Class::Light)?;
    let scope_rel = grant
        .scope()
        .ok_or("the grant attached no scope")?
        .rel()
        .to_owned();
    let policy = "default-src 'self'";
    let driven = (|| -> Result<(), String> {
        let handle = serve_start(&grant, binary, &site, Some(policy))?;
        let origin = handle.origin.clone();
        let host = origin_host_of(&origin)?;
        if !host.ends_with(".localhost") {
            return Err(format!("origin {origin:?} is not a *.localhost host"));
        }
        port_below_ephemeral(&format!("ws://127.0.0.1:{}/", handle.port))?;
        let placed = webprobe_lease::pid_cgroup(&webprobe_lease::ProcRoots::host(), handle.pid)
            .map_err(|e| e.to_string())?;
        if placed != scope_rel {
            return Err(format!(
                "serve pid {} runs outside {}",
                handle.pid, scope_rel
            ));
        }
        let response = fetch(handle.port, "/exec.html")?;
        if !response.starts_with("HTTP/1.1 200") {
            return Err(format!(
                "the served page answered {:?}",
                response.lines().next()
            ));
        }
        let header = csp_header(&response).ok_or("no Content-Security-Policy header came back")?;
        if !header.contains(policy) {
            return Err(format!(
                "the CSP header is {header:?}, want the policy {policy:?}"
            ));
        }
        if fetch(handle.port, "/absent.html")?.starts_with("HTTP/1.1 200") {
            return Err("a missing page answered 200".to_owned());
        }
        let port = handle.port;
        handle.stop().map_err(|e| e.to_string())?;
        port_refused(port)?;
        println!("  serve-journey: {origin} served, {policy} present, port {port} free");
        // The default has none: the same root and grant derive the same
        // port, now free, and no header comes back.
        let plain = serve_start(&grant, binary, &site, None)?;
        let plain_port = plain.port;
        if plain_port != port {
            return Err(format!(
                "the derivation moved the port: {} then {plain_port}",
                port
            ));
        }
        let plain_response = fetch(plain_port, "/exec.html")?;
        if !plain_response.starts_with("HTTP/1.1 200") {
            return Err("the second serve never answered".to_owned());
        }
        if let Some(header) = csp_header(&plain_response) {
            return Err(format!("the default carries {header:?}"));
        }
        plain.stop().map_err(|e| e.to_string())?;
        port_refused(plain_port)?;
        Ok(())
    })();
    let release = grant.release(&mut |_| {});
    driven?;
    release.map_err(|e| format!("the release: {e}"))?;
    if scope.exists() {
        return Err(format!("scope {} outlived the release", scope.display()));
    }
    no_processes(&serve_pattern(binary))
}

/// The host word an origin names, its port and scheme stripped.
fn origin_host_of(origin: &str) -> Result<String, String> {
    let body = origin
        .strip_prefix("http://")
        .ok_or_else(|| format!("{origin:?} is not an http origin"))?;
    body.split(':')
        .next()
        .map(str::to_owned)
        .ok_or_else(|| format!("{origin:?} names no host"))
}

/// An occupied port refuses by name before anything launches: the
/// second serve of one root derives the first's port, its probe sees it
/// held, and the run would exit through the infra row 4.
fn serve_occupied(binary: &str, fixtures: &Path, dir: &Path) -> Result<(), String> {
    if binary.is_empty() {
        return Err("pass --binary <webprobe>; the case runs it as the serve child".to_owned());
    }
    let site = fixtures.join("site");
    let (grant, scope) = granted(dir, Class::Light)?;
    let driven = (|| -> Result<(), String> {
        let first = serve_start(&grant, binary, &site, None)?;
        let port = first.port;
        let held = webprobe_ext::serve::place(
            &grant,
            Path::new(binary),
            &webprobe_ext::serve::Spec {
                dir: site.clone(),
                command: None,
                health: None,
                name: "second".to_owned(),
                csp: None,
            },
        );
        let refused = match held {
            Err(webprobe_ext::serve::Error::PortOccupied { port: held }) if held == port => held,
            Err(other) => return Err(format!("the second place failed as {other}")),
            Ok(_) => return Err("the second serve started beside the first".to_owned()),
        };
        serve_codes_are_exit_row()?;
        println!("  serve-occupied: port {refused} refused by name");
        first.stop().map_err(|e| e.to_string())?;
        port_refused(port)
    })();
    let release = grant.release(&mut |_| {});
    driven?;
    release.map_err(|e| format!("the release: {e}"))?;
    if scope.exists() {
        return Err(format!("scope {} outlived the release", scope.display()));
    }
    no_processes(&serve_pattern(binary))
}

/// A readiness bound of zero admits no wait: the gate expires by name
/// with the child stopped and the port free.
fn serve_readiness(binary: &str, fixtures: &Path, dir: &Path) -> Result<(), String> {
    if binary.is_empty() {
        return Err("pass --binary <webprobe>; the case runs it as the serve child".to_owned());
    }
    let site = fixtures.join("site");
    let (grant, scope) = granted(dir, Class::Light)?;
    let driven = (|| -> Result<(), String> {
        let spec = webprobe_ext::serve::Spec {
            dir: site,
            command: None,
            health: None,
            name: "site".to_owned(),
            csp: None,
        };
        let pending = webprobe_ext::serve::place(&grant, Path::new(binary), &spec)
            .map_err(|e| e.to_string())?;
        match pending.ready(Duration::ZERO) {
            Err(webprobe_ext::serve::Error::ReadinessExpired { ms: 0, .. }) => {}
            Err(other) => return Err(format!("the gate ended as {other}")),
            Ok(handle) => return Err(format!("a zero bound admitted port {}", handle.port)),
        }
        serve_codes_are_exit_row()?;
        println!("  serve-readiness: the zero bound expired by name");
        Ok(())
    })();
    let release = grant.release(&mut |_| {});
    driven?;
    release.map_err(|e| format!("the release: {e}"))?;
    if scope.exists() {
        return Err(format!("scope {} outlived the release", scope.display()));
    }
    no_processes(&serve_pattern(binary))
}

/// No port a serve derives is one the browser refuses to open, and no
/// port is passed over but those the browser refuses and the two the
/// Fetch standard blocks that chromium opens. The browser is asked at a
/// loopback address of the case's own, where nothing else listens.
fn serve_ports(browser: &Browser, dir: &Path) -> Result<(), String> {
    const ROOTS: u32 = 1_000_000;
    let window = fs::read_to_string(PORT_RANGE).map_err(|e| format!("{PORT_RANGE}: {e}"))?;
    let low = window
        .split_whitespace()
        .next()
        .and_then(|first| first.parse::<u16>().ok())
        .ok_or_else(|| format!("{PORT_RANGE} holds no lower bound"))?;
    let mut derived = std::collections::BTreeSet::new();
    for root in 0..ROOTS {
        let port = webprobe_ext::serve::derived_port("grant", Path::new(&format!("/site/{root}")))
            .map_err(|e| e.to_string())?;
        derived.insert(port);
    }
    if derived.iter().any(|port| !(1024..low).contains(port)) {
        return Err(format!("a derived port is outside 1024 to {low}"));
    }
    let (grant, scope) = granted(dir, browser.class)?;
    let home = home(dir)?;
    let driven = (|| -> Result<(), String> {
        let mut driver = connect(&grant, browser, &home).map_err(|e| e.to_string())?;
        let session = driver
            .attach("about:blank", None)
            .map_err(|e| e.to_string())?;
        let tree = session
            .call("Page.getFrameTree", json!({}))
            .map_err(|e| e.to_string())?;
        let frame = &tree["frameTree"]["frame"]["id"];
        let mut refused = Vec::new();
        for port in 1024..low {
            let url = format!("http://127.77.0.1:{port}/");
            let options = json!({ "disableCache": true, "includeCredentials": false });
            let answer = session
                .call(
                    "Network.loadNetworkResource",
                    json!({ "frameId": frame, "url": url, "options": options }),
                )
                .map_err(|e| e.to_string())?;
            if answer["resource"]["netErrorName"] == json!("net::ERR_UNSAFE_PORT") {
                refused.push(port);
            }
        }
        if refused.is_empty() {
            return Err("the browser refused no port, so nothing was judged".to_owned());
        }
        let given: Vec<_> = refused.iter().filter(|p| derived.contains(p)).collect();
        if !given.is_empty() {
            return Err(format!(
                "a serve may get {given:?}, which the browser refuses"
            ));
        }
        let lost: Vec<_> = (1024..low)
            .filter(|port| !derived.contains(port) && !refused.contains(port))
            .filter(|port| ![4190, 6679].contains(port))
            .collect();
        if !lost.is_empty() {
            return Err(format!("no serve gets {lost:?}, which the browser opens"));
        }
        println!(
            "  serve-ports: {} ports derived, none of them among the refused {refused:?}",
            derived.len()
        );
        driver.close_target(&session).map_err(|e| e.to_string())?;
        driver.close();
        Ok(())
    })();
    let release = grant.release(&mut |_| {});
    driven?;
    release.map_err(|e| format!("the release: {e}"))?;
    if scope.exists() {
        return Err(format!("scope {} outlived the release", scope.display()));
    }
    no_processes(&browser.pattern())
}

/// A serve port must lie below the kernel's ephemeral window.
fn port_below_ephemeral(url: &str) -> Result<(), String> {
    let port = url
        .trim_start_matches("ws://")
        .split(['/', ':'])
        .find_map(|word| word.parse::<u16>().ok())
        .ok_or_else(|| format!("{url:?} names no port"))?;
    let window = fs::read_to_string(PORT_RANGE).map_err(|e| format!("{PORT_RANGE}: {e}"))?;
    let floor = window
        .split_whitespace()
        .next()
        .and_then(|first| first.parse::<u16>().ok())
        .ok_or_else(|| format!("{PORT_RANGE} holds no lower bound"))?;
    if port < floor {
        Ok(())
    } else {
        Err(format!(
            "serve port {port} is inside the window from {floor}"
        ))
    }
}

/// The connect-navigate-evaluate journey, the cgroup witness, and the
/// whole-scope teardown with the close duration recorded.
fn journey(browser: &Browser, fixtures: &Path, dir: &Path) -> Result<(), String> {
    let (grant, scope) = granted(dir, browser.class)?;
    let home = home(dir)?;
    let page = Page::serve(&fixtures.join("page.html"))?;
    let driven = (|| -> Result<(), String> {
        let mut driver = connect(&grant, browser, &home).map_err(|e| e.to_string())?;
        let endpoint = driver.url.clone();
        let session = driver
            .attach("about:blank", None)
            .map_err(|e| e.to_string())?;
        load(&session, &page.url)?;
        let marker = session
            .evaluate("window.__webprobeMarker")
            .map_err(|e| e.to_string())?;
        if marker != json!("driven") {
            return Err(format!("the page answered {marker:?}"));
        }
        let count = witnessed(&grant)?;
        if browser.class == Class::Light {
            port_below_ephemeral(&endpoint)?;
        }
        let (close, exit) = {
            driver.close_target(&session).map_err(|e| e.to_string())?;
            let teardown = driver.close();
            (teardown.close.close_ms, teardown.exit)
        };
        // The light class is signalled, so the websocket close
        // handshake is its graceful record. The full class closes
        // itself over CDP first — the flush a reused profile needs —
        // and its graceful record is the browser's own clean exit.
        match browser.class {
            Class::Light => {
                if close == 0 {
                    return Err("the websocket close recorded no duration".to_owned());
                }
            }
            _ => {
                if exit != Some(0) {
                    return Err(format!(
                        "the browser self-closed with {exit:?}, not a clean exit 0"
                    ));
                }
            }
        }
        println!(
            "  journey: {} class over {} to {}, {count} pid(s) in scope, close {close} ms",
            browser.word(),
            browser.binary.display(),
            page.url,
        );
        Ok(())
    })();
    drop(page);
    let release = grant.release(&mut |_| {});
    driven?;
    release.map_err(|e| format!("the release: {e}"))?;
    if scope.exists() {
        return Err(format!("scope {} outlived the release", scope.display()));
    }
    no_processes(&browser.pattern())
}

/// Navigate to `url` and await its load event on the event stream.
fn load(session: &Session, url: &str) -> Result<(), String> {
    let loads = session.subscribe("Page.loadEventFired");
    session
        .call("Page.navigate", json!({ "url": url }))
        .map_err(|e| e.to_string())?;
    loads
        .recv_timeout(Duration::from_secs(10))
        .map_err(|_| format!("no Page.loadEventFired for {url} within 10 s"))?;
    Ok(())
}

/// The whole-scope teardown of a stalled browser: SIGSTOP the main
/// process, close bounded, release; the scope must still end empty.
fn sigstop(browser: &Browser, dir: &Path) -> Result<(), String> {
    let (grant, scope) = granted(dir, browser.class)?;
    let home = home(dir)?;
    let driven = (|| -> Result<(), String> {
        let spawned = webprobe_driver::launch::start(
            &grant,
            &launch_cfg(browser, &home, &home.join("profile")),
        )
        .map_err(|e| e.to_string())?;
        let pid = spawned.pid;
        let who = identity(&grant, browser)?;
        let mut driver = spawned.connect(who).map_err(|e| e.to_string())?;
        let session = driver
            .attach("about:blank", None)
            .map_err(|e| e.to_string())?;
        signal(pid, libc::SIGSTOP).map_err(|e| format!("SIGSTOP {pid}: {e}"))?;
        // A stopped browser answers nothing — that is the case — so the
        // bounded close must carry the teardown past the refused step.
        if driver.close_target(&session).is_ok() {
            return Err("the stopped browser answered the close".to_owned());
        }
        let teardown = driver.close();
        println!(
            "  sigstop: close target refused, graceful={} in {} ms",
            teardown.close.graceful, teardown.close.close_ms
        );
        Ok(())
    })();
    let release = grant.release(&mut |_| {});
    driven?;
    release.map_err(|e| format!("the release: {e}"))?;
    if scope.exists() {
        return Err(format!("scope {} outlived the release", scope.display()));
    }
    no_processes(&browser.pattern())
}

fn launch_cfg<'a>(browser: &'a Browser, home: &'a Path, profile: &'a Path) -> LaunchConfig<'a> {
    LaunchConfig {
        binary: &browser.binary,
        class: browser.class,
        home,
        user_data_dir: profile,
        extension: None,
        version: browser.version.as_deref(),
        mounts: &[],
        host_map: &[],
        tls: None,
        proxy: None,
        output: None,
        automation_reported: false,
    }
}

/// The crash code's exit row: the name a run's verdict would carry,
/// and the row it exits through.
fn crash_is_exit_row() -> Result<(), String> {
    use webprobe_report::Code;
    use webprobe_report::Exit;
    if Code::BackendCrashed.spelling() != "backend-crashed" {
        return Err("the crash code lost its spelling".to_owned());
    }
    match Code::BackendCrashed.class() {
        Exit::Infra if Exit::Infra.code() == 4 => Ok(()),
        other => Err(format!(
            "the crash code exits through {}, not the infra row 4",
            other.code()
        )),
    }
}

/// A browser killed while the connect's handshake stalls: the failure
/// is a crash by name — the driver names it and the report table maps
/// it to the exit row a run would take — never a launch failure or a
/// hang.
fn crashed_mid_connect(browser: &Browser, dir: &Path) -> Result<(), String> {
    let (grant, scope) = granted(dir, browser.class)?;
    let home = home(dir)?;
    let driven = (|| -> Result<(), String> {
        let mut spawned = webprobe_driver::launch::start(
            &grant,
            &launch_cfg(browser, &home, &home.join("profile")),
        )
        .map_err(|e| e.to_string())?;
        let pid = spawned.pid;
        let (_, address) = spawned.endpoint().map_err(|e| e.to_string())?;
        let until = Instant::now() + READY;
        while TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_err() {
            if Instant::now() > until {
                return Err(format!("{address} never answered"));
            }
            thread::sleep(Duration::from_millis(50));
        }
        let who = identity(&grant, browser)?;
        signal(pid, libc::SIGSTOP).map_err(|e| format!("SIGSTOP {pid}: {e}"))?;
        let stalled = thread::spawn(move || spawned.connect(who).map(|_| ()));
        thread::sleep(Duration::from_millis(300));
        signal(pid, libc::SIGKILL).map_err(|e| format!("SIGKILL {pid}: {e}"))?;
        match stalled.join() {
            Ok(Ok(())) => Err("the connect survived the kill".to_owned()),
            Ok(Err(DriverError::BackendCrashed(why))) => {
                crash_is_exit_row()?;
                println!("  crashed-mid-connect: {why}");
                Ok(())
            }
            Ok(Err(other)) => Err(format!("the connect failed as {other}")),
            Err(_) => Err("the connect thread panicked".to_owned()),
        }
    })();
    let release = grant.release(&mut |_| {});
    driven?;
    release.map_err(|e| format!("the release: {e}"))?;
    if scope.exists() {
        return Err(format!("scope {} outlived the release", scope.display()));
    }
    no_processes(&browser.pattern())
}

/// A browser killed while a call waits: the pending call learns the
/// crash by name and the teardown still ends with an empty scope.
fn crashed_mid_run(browser: &Browser, fixtures: &Path, dir: &Path) -> Result<(), String> {
    let (grant, scope) = granted(dir, browser.class)?;
    let home = home(dir)?;
    let page = Page::serve(&fixtures.join("page.html"))?;
    let driven = (|| -> Result<(), String> {
        let spawned = webprobe_driver::launch::start(
            &grant,
            &launch_cfg(browser, &home, &home.join("profile")),
        )
        .map_err(|e| e.to_string())?;
        let pid = spawned.pid;
        let who = identity(&grant, browser)?;
        let mut driver = spawned.connect(who).map_err(|e| e.to_string())?;
        let session = driver.attach(&page.url, None).map_err(|e| e.to_string())?;
        let waiting = session.clone();
        let slow = thread::spawn(move || {
            waiting.call_within(
                "Runtime.evaluate",
                json!({ "expression": "while(true){}", "returnByValue": true }),
                Duration::from_secs(5),
            )
        });
        thread::sleep(Duration::from_millis(300));
        signal(pid, libc::SIGKILL).map_err(|e| format!("SIGKILL {pid}: {e}"))?;
        let answered = slow
            .join()
            .map_err(|_| "the call thread panicked".to_owned())?;
        match answered {
            Err(DriverError::BackendCrashed(why)) => {
                crash_is_exit_row()?;
                println!("  crashed-mid-run: {why}");
            }
            Err(other) => return Err(format!("the call failed as {other}")),
            Ok(_) => return Err("the call answered a dead browser".to_owned()),
        }
        let teardown = driver.close();
        println!(
            "  crashed-mid-run: closed after the crash, graceful={} in {} ms",
            teardown.close.graceful, teardown.close.close_ms
        );
        Ok(())
    })();
    drop(page);
    let release = grant.release(&mut |_| {});
    driven?;
    release.map_err(|e| format!("the release: {e}"))?;
    if scope.exists() {
        return Err(format!("scope {} outlived the release", scope.display()));
    }
    no_processes(&browser.pattern())
}

/// An override whose version matches no verified revision: the retired
/// nightly, run through `webprobe run` to exit 4 at its first provider
/// call — no transport answers it — with the conservative light set
/// and its note in `run.json`.
fn unknown_light(
    binary: &str,
    fixtures: &Path,
    dir: &Path,
    stderr_word: &str,
) -> Result<Verdict, String> {
    if binary.is_empty() {
        return Err("pass --binary <webprobe>; the case runs the real binary".to_owned());
    }
    let override_path = PathBuf::from(NIGHTLY);
    if !override_path.is_file() {
        return Ok(Verdict::Elided(format!(
            "{} is not a file; the unknown-override case runs the retired nightly, \
             which this host does not carry",
            override_path.display()
        )));
    }
    // The override's own version line is the oracle the run's identity
    // must name, verbatim and unverified.
    let probed = Command::new(&override_path)
        .arg("version")
        .output()
        .map_err(|e| format!("{} version: {e}", override_path.display()))?;
    let version = String::from_utf8_lossy(&probed.stdout).trim().to_owned();
    if version.is_empty() {
        return Err(format!(
            "{} version printed nothing",
            override_path.display()
        ));
    }
    let root = dir.join("root");
    fs::create_dir_all(&root).map_err(|e| format!("{}: {e}", root.display()))?;
    let doc = fs::read(fixtures.join("light.kdl")).map_err(|e| e.to_string())?;
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    // The run's records land under the state root, so the case's run
    // stays out of the real one.
    let state = dir.join("state");
    fs::create_dir_all(&state).map_err(|e| format!("{}: {e}", state.display()))?;
    let mut command = Command::new(binary);
    command
        .args(["run", "--light-binary"])
        .arg(&override_path)
        .arg("--root")
        .arg(&root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("XDG_STATE_HOME", &state)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|e| format!("{binary}: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("the child's stdin is not piped")?;
    let fed = thread::spawn(move || stdin.write_all(&doc).map(|_| ()));
    let output = child
        .wait_with_output()
        .map_err(|e| format!("{binary}: {e}"))?;
    let _ = fed.join();
    let stderr = String::from_utf8_lossy(&output.stderr);
    // The document's base is unreachable by design, so the run ends at
    // its navigation: the launch, the identity and the limitation are
    // all recorded before the first step runs.
    match output.status.code() {
        Some(3) => {}
        other => return Err(format!("exit {other:?}, want 3; stderr {stderr:?}")),
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    // An unknown build may time the navigation out or refuse the
    // unresolvable host at once; either ends the run at its goto.
    if !stdout.contains("goto")
        || !(stdout.contains("step-timeout") || stdout.contains("navigation-failed"))
    {
        return Err(format!(
            "stdout lacks the bounded navigation failure: {stdout:?}"
        ));
    }
    if !stderr.contains(stderr_word) {
        return Err(format!("stderr lacks {stderr_word:?}: {stderr:?}"));
    }
    let record = run_record(&state.join("webprobe").join("runs"))?;
    let launch = record
        .get("browser")
        .and_then(|browser| browser.get("launch"))
        .ok_or("run.json carries no browser.launch")?;
    let identity = launch
        .get("identity")
        .ok_or("run.json carries no identity")?;
    if identity.get("verified") != Some(&json!(false)) {
        return Err(format!("identity {identity:?} claims verification"));
    }
    if identity.get("version").and_then(Value::as_str) != Some(version.as_str()) {
        return Err(format!(
            "identity {identity:?} names not the override's version {version:?}"
        ));
    }
    if identity.get("declaration").and_then(Value::as_str) != Some("conservative-light") {
        return Err(format!(
            "identity {identity:?} declares not the conservative light set"
        ));
    }
    let limits = record
        .get("limitations")
        .and_then(Value::as_array)
        .ok_or("run.json carries no limitations")?;
    if !limits.iter().any(|l| l == "unverified-browser-identity") {
        return Err(format!("limitations {limits:?} lack the identity note"));
    }
    println!("  unknown-light: {version} override conservative, noted, exit 3 at navigation");
    Ok(Verdict::Pass)
}

/// The one run.json under a run root, walked; more than one is a
/// failure, none is a failure.
fn run_record(root: &Path) -> Result<Value, String> {
    run_file(root, "run.json")
}

/// Unmounts a case's tmpfs on every way out of the exec case.
struct Unmount(PathBuf);

impl Drop for Unmount {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg(&self.0).status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One self-signed TLS origin: a certificate minted into the case's
/// scratch, `openssl s_server` serving one document from it. With
/// `verify` it also demands a client certificate, so only a
/// policy-selected one loads a page.
struct Tls {
    origin: String,
    child: std::process::Child,
}

impl Tls {
    fn start(dir: &Path, verify: Option<&Path>) -> Result<Self, String> {
        let at = dir.join("tls");
        fs::create_dir_all(&at).map_err(|e| format!("{}: {e}", at.display()))?;
        let docs = dir.join("tlsdoc");
        fs::create_dir_all(&docs).map_err(|e| format!("{}: {e}", docs.display()))?;
        fs::write(
            docs.join("index.html"),
            "<!doctype html><html><body><span data-testid=\"tls\">tls-ok</span></body></html>\n",
        )
        .map_err(|e| format!("{}: {e}", docs.join("index.html").display()))?;
        let run = |args: &[&str]| -> Result<(), String> {
            let done = Command::new("/usr/bin/openssl")
                .args(args)
                .current_dir(&at)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            match done {
                Ok(status) if status.success() => Ok(()),
                other => Err(format!(
                    "openssl {}: {other:?}",
                    args.first().unwrap_or(&"")
                )),
            }
        };
        run(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
            "-days",
            "1",
            "-subj",
            "/CN=127.0.0.1",
        ])?;
        // A free loopback port, probed by binding and letting go; the
        // server then binds it for the case's life.
        let listener =
            TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("a loopback port: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("the port: {e}"))?
            .port();
        drop(listener);
        let mut server = Command::new("/usr/bin/openssl");
        server
            .arg("s_server")
            .arg("-accept")
            .arg(format!("127.0.0.1:{port}"))
            .arg("-key")
            .arg(at.join("key.pem"))
            .arg("-cert")
            .arg(at.join("cert.pem"))
            .arg("-WWW")
            .arg("-quiet");
        if let Some(ca) = verify {
            server
                .arg("-Verify")
                .arg("1")
                .arg("-verify_return_error")
                .arg("-CAfile")
                .arg(ca);
        }
        let child = server
            .current_dir(&docs)
            // A server of the case's life, never an interactive one:
            // its stdin is null so it never waits on the harness's.
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("openssl s_server: {e}"))?;
        let mut tls = Self {
            origin: format!("https://127.0.0.1:{port}"),
            child,
        };
        // Readiness is the server accepting a connection: the TLS
        // handshake itself is the run's to make, over chromium. One
        // bounded poll, never an unbounded wait.
        let started = std::time::Instant::now();
        loop {
            match TcpStream::connect(("127.0.0.1", port)) {
                Ok(_) => return Ok(tls),
                Err(error) => {
                    if let Ok(Some(status)) = tls.child.try_wait() {
                        return Err(format!("openssl s_server exited with {status}"));
                    }
                    if started.elapsed() >= Duration::from_secs(30) {
                        return Err(format!(
                            "the tls origin never accepted a connection in 30 s \
                             (last: {error})"
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }
    }
}

impl Drop for Tls {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Copy a fixture tree into the scratch root a case runs under.
fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    fs::create_dir_all(to).map_err(|e| format!("{}: {e}", to.display()))?;
    for entry in fs::read_dir(from).map_err(|e| format!("{}: {e}", from.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target).map_err(|e| format!("{}: {e}", target.display()))?;
        }
    }
    Ok(())
}

/// A client certificate, its key and its CA, minted into `at` for a
/// client-cert case's documents to name.
fn make_certs(at: &Path) -> Result<(), String> {
    fs::create_dir_all(at).map_err(|e| format!("{}: {e}", at.display()))?;
    let run = |args: &[&str]| -> Result<(), String> {
        let done = Command::new("/usr/bin/openssl")
            .args(args)
            .current_dir(at)
            .status();
        match done {
            Ok(status) if status.success() => Ok(()),
            other => Err(format!(
                "openssl {}: {other:?}",
                args.first().unwrap_or(&"")
            )),
        }
    };
    run(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-days",
        "1",
        "-subj",
        "/CN=webprobe-drive-ca",
    ])?;
    run(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "client.key",
        "-out",
        "client.csr",
        "-subj",
        "/CN=webprobe-drive-client",
    ])?;
    run(&[
        "x509",
        "-req",
        "-in",
        "client.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-days",
        "1",
        "-out",
        "client.pem",
    ])?;
    Ok(())
}

/// Rewrite a persistent profile's `Local State` version marker to a
/// browser no managed install will ever name, so the next run refuses
/// the profile by name.
fn bump_marker(profile: &Path) -> Result<(), String> {
    let path = profile.join("Local State");
    let mut value: Value = serde_json::from_str(
        &fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?,
    )
    .map_err(|e| format!("{}: {e}", path.display()))?;
    value
        .as_object_mut()
        .ok_or("the Local State is no object")?
        .insert("webprobe".to_owned(), json!({ "chromium": "9999.0.0.0" }));
    fs::write(
        &path,
        serde_json::to_vec(&value).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("{}: {e}", path.display()))
}

/// One exec case: run the real binary against a served loopback
/// page, judge its exit code, its named codes and its run tree.
/// The document's `{{CLASS}}` and `{{BASE}}` are rewritten per case.
fn exec_case(
    binary: &str,
    light: &str,
    fixtures: &Path,
    dir: &Path,
    case: &Case,
    name: &str,
) -> Result<(), String> {
    if binary.is_empty() {
        return Err("pass --binary <webprobe>; the case runs the real binary".to_owned());
    }
    let class = if case.class { "full" } else { "light" };
    let doc = fs::read_to_string(fixtures.join(format!("exec-{}.kdl", case.doc)))
        .map_err(|e| format!("the exec document: {e}"))?;

    let doc = doc.replace("{{CLASS}}", class);
    let page = served(fixtures, case)?;
    let doc = doc.replace("{{BASE}}", page.url.trim_end_matches('/'));
    // A tmpfs case puts the run tree on a filesystem too small for
    // the captured artifact: the shot's write fails on real i/o,
    // leaving a truncated file. The profile tree is symlinked off the
    // tmpfs, so the browser still fits.
    let mounted = case.tmpfs.map(|mib| {
        let at = dir.join("tiny");
        fs::create_dir_all(&at).map_err(|e| format!("{}: {e}", at.display()))?;
        let mounted = Command::new("mount")
            .arg("-t")
            .arg("tmpfs")
            .arg("-o")
            .arg(format!("size={mib}m"))
            .arg("tmpfs")
            .arg(&at)
            .status();
        match mounted {
            Ok(status) if status.success() => Ok(at),
            other => Err(format!("mount -t tmpfs at {}: {other:?}", at.display())),
        }
    });
    let mounted = mounted.transpose()?;
    // Unmount on every way out, before the scratch directory goes.
    let _unmount = mounted.as_ref().map(|at| Unmount(at.clone()));
    let state = mounted.clone().unwrap_or_else(|| dir.join("state"));
    fs::create_dir_all(&state).map_err(|e| format!("{}: {e}", state.display()))?;
    if mounted.is_some() {
        let off = dir.join("profiles-real");
        fs::create_dir_all(&off).map_err(|e| format!("{}: {e}", off.display()))?;
        fs::create_dir_all(state.join("webprobe"))
            .map_err(|e| format!("{}: {e}", state.join("webprobe").display()))?;
        std::os::unix::fs::symlink(&off, state.join("webprobe").join("profiles"))
            .map_err(|e| format!("{}: {e}", state.join("webprobe").join("profiles").display()))?;
    }
    let left = case.left.then(|| LeftTrees::beside(&state)).transpose()?;
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    // The canonical fixtures dir, three levels up the repo root the
    // serve documents name their fixture sites under.
    let canonical = fixtures
        .canonicalize()
        .map_err(|e| format!("{}: {e}", fixtures.display()))?;
    let repo = canonical
        .ancestors()
        .nth(3)
        .ok_or("the fixtures path names no repo root")?
        .to_path_buf();
    // A scratch-root case runs with the scratch as its document root,
    // holding the extension tree and certificate material its
    // documents name. A providers-root case plants the root-default
    // manifest and the fixture provider scripts there.
    let provider_fixtures = repo.join("tests").join("fixtures").join("providers");
    let mut root = if case.scratch_root {
        copy_tree(&canonical.join("ext"), &dir.join("ext"))?;
        copy_tree(&canonical.join("site"), &dir.join("site"))?;
        if let Some((name, size)) = &case.gen_page {
            let to = dir.join("site").join(name);
            fs::write(&to, generated_page(*size)).map_err(|e| format!("{}: {e}", to.display()))?;
        }
        if case.certs {
            make_certs(&dir.join("certs"))?;
        }
        dir.to_path_buf()
    } else {
        repo
    };
    if !case.providers_root.is_empty() {
        let manifest = provider_fixtures.join(&case.providers_root);
        fs::copy(&manifest, dir.join("webprobe-providers.kdl"))
            .map_err(|e| format!("{}: {e}", manifest.display()))?;
        let scripts = fs::read_dir(&provider_fixtures)
            .map_err(|e| format!("{}: {e}", provider_fixtures.display()))?;
        for script in scripts.flatten() {
            let path = script.path();
            if path.extension().is_some_and(|ext| ext == "py") {
                let to = dir.join(script.file_name());
                fs::copy(&path, &to).map_err(|e| format!("{}: {e}", to.display()))?;
                set_executable(&to)?;
            }
        }
        root = dir.to_path_buf();
    }
    // A TLS case serves one self-signed origin as `{{TLS}}`; an mTLS
    // case's origin also demands a client certificate, and the case
    // audits `/etc` around the run.
    let audit = if case.mtls {
        Some(EtcAudit::before()?)
    } else {
        None
    };
    let tls = if case.tls || case.mtls {
        let verify = case
            .mtls
            .then(|| dir.join("certs").join("ca.pem"))
            .filter(|ca| ca.is_file());
        Some(Tls::start(dir, verify.as_deref())?)
    } else {
        None
    };
    let doc = doc.replace("{{TLS}}", tls.as_ref().map_or("", |tls| &tls.origin));
    // A force-install case packs the extension into a CRX, derives its
    // policy id from the packing key, and serves the update manifest
    // over plain http as `{{EXTID}}` and `{{EXTURL}}`.
    let ext_force = if case.ext_force {
        Some(ExtForce::start(dir, &canonical.join("ext").join("hello"))?)
    } else {
        None
    };
    let doc = doc.replace(
        "{{EXTID}}",
        ext_force.as_ref().map_or("", |served| &served.id),
    );
    let doc = doc.replace(
        "{{EXTURL}}",
        ext_force.as_ref().map_or("", |served| &served.manifest_url),
    );
    // One run of the binary over one document; every case's judged run
    // is its own doc, a seed run having gone before it when the case
    // names one.
    let mut extra_args = case.args.clone();
    if !case.providers.is_empty() {
        extra_args.push("--providers".to_owned());
        extra_args.push(
            provider_fixtures
                .join(&case.providers)
                .to_string_lossy()
                .into_owned(),
        );
    }
    if case.shell_stub {
        let stub = dir.join("chrome-headless-shell");
        fs::write(&stub, "#!/bin/sh\nexit 0\n").map_err(|e| format!("{}: {e}", stub.display()))?;
        set_executable(&stub)?;
        extra_args.push("--browser-path".to_owned());
        extra_args.push(stub.to_string_lossy().into_owned());
    }
    // A mapping case points its hostname at the page's own loopback
    // port: the document reaches the page by that name alone.
    let page_port = page
        .url
        .trim_end_matches('/')
        .rsplit(':')
        .next()
        .and_then(|port| port.parse::<u16>().ok())
        .ok_or_else(|| format!("the page url {:?} names no port", page.url))?;
    if let Some(host) = case.map_host.as_deref().filter(|host| *host != "none") {
        extra_args.push("--map-host".to_owned());
        extra_args.push(format!("{host}=127.0.0.1:{page_port}"));
    }
    // A TLS case maps its hostname onto the plain page and fronts it
    // with the run's TLS; a foreign hostname is mapped, unfronted, onto
    // the case's own self-signed TLS origin.
    if let Some(host) = &case.tls_host {
        extra_args.push("--map-host".to_owned());
        extra_args.push(format!("{host}=127.0.0.1:{page_port}"));
        extra_args.push("--tls-host".to_owned());
        extra_args.push(host.clone());
    }
    let foreign = match &case.foreign_host {
        Some(host) => {
            let port = tls
                .as_ref()
                .and_then(|tls| tls.origin.rsplit(':').next())
                .and_then(|port| port.parse::<u16>().ok())
                .ok_or("a foreign-host case serves no TLS origin; add tls=1")?;
            extra_args.push("--map-host".to_owned());
            extra_args.push(format!("{host}=127.0.0.1:{port}"));
            Some((host.clone(), port))
        }
        None => None,
    };
    if case.broken_stub {
        // Resolves, then dies at launch: the run's own launch failure.
        let stub = dir.join("chrome-broken");
        fs::write(&stub, "#!/bin/sh\nexit 1\n").map_err(|e| format!("{}: {e}", stub.display()))?;
        set_executable(&stub)?;
        extra_args.push("--browser-path".to_owned());
        extra_args.push(stub.to_string_lossy().into_owned());
    }
    let invoke = |doc: &str| -> Result<(std::process::Output, String), String> {
        let mut command = Command::new(binary);
        if case.runs_dir_first {
            // Where the records land anyway: only the flag's place differs.
            command.arg("--runs-dir").arg(state.join("webprobe/runs"));
        }
        command.arg("run");
        command.arg("--format").arg(&case.format);
        for arg in &extra_args {
            command.arg(arg);
        }
        command.arg("--root").arg(&root);
        if !case.class && !light.is_empty() {
            command.arg("--light-binary").arg(light);
        }
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .env("XDG_STATE_HOME", &state)
            .env("WEBPROBE_BROWSERS_HOME", browsers_home()?);
        // How this host reaches the npm registry, for the audit steps
        // whose runner resolves a package: its proxy and that proxy's CA.
        // A case that sets a proxy variable of its own states the whole
        // proxy environment: the host's NO_PROXY would otherwise exempt
        // the loopback the case means to send through its proxy.
        let own_proxy = case.envs.iter().any(|(name, _)| is_proxy(name));
        for (name, value) in std::env::vars() {
            if reaches_registry(&name) && !(own_proxy && is_proxy(&name)) {
                command.env(name, value);
            }
        }
        for (name, value) in &case.envs {
            command.env(name, value);
        }
        if !case.providers_env.is_empty() {
            command.env(
                "WEBPROBE_PROVIDERS",
                provider_fixtures
                    .join(&case.providers_env)
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|e| format!("{binary}: {e}"))?;
        let mut stdin = child.stdin.take().ok_or("the child's stdin is not piped")?;
        let text = doc.to_owned();
        let fed = std::thread::spawn(move || stdin.write_all(text.as_bytes()).map(|_| ()));
        let output = child
            .wait_with_output()
            .map_err(|e| format!("{binary}: {e}"))?;
        let _ = fed.join();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        Ok((output, stderr))
    };
    // A concurrency case holds the install's policy lock itself, with
    // `flock`, while the judged run refuses `mtls-install-busy` by name.
    // The refusal is taken before the run queues for a lease, so what it
    // judges is the lock, and no second leased run is needed to hold it:
    // a host whose free budget fits one full lease and not two judges
    // the same row as any other.
    let holder = if case.concurrent_mtls {
        Some(hold_policy_lock()?)
    } else {
        None
    };
    if let Some(seed) = &case.seed {
        let seed_doc = fs::read_to_string(fixtures.join(format!("exec-{seed}.kdl")))
            .map_err(|e| format!("the seed document: {e}"))?;
        let seed_doc = seed_doc.replace("{{CLASS}}", class);
        let seed_doc = seed_doc.replace("{{BASE}}", page.url.trim_end_matches('/'));
        let seed_doc = seed_doc.replace("{{TLS}}", tls.as_ref().map_or("", |tls| &tls.origin));
        let (output, stderr) = invoke(&seed_doc)?;
        match output.status.code() {
            Some(0) => {}
            other => {
                return Err(format!("the seed run exited {other:?}: {stderr}"));
            }
        }
        if let Some(profile) = &case.newer_marker {
            bump_marker(&root.join(profile))?;
        }
    }
    // The run trees standing before the judged run: a seed run's tree
    // goes before the record checks, so they judge the judged run
    // alone.
    let runs_root = state.join("webprobe").join("runs");
    let standing: Vec<PathBuf> = fs::read_dir(&runs_root)
        .map(|entries| entries.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    let hosts_before = case.hosts_unchanged.then(hosts_file).transpose()?;
    let (output, stderr) = invoke(&doc)?;
    if let Some(before) = hosts_before
        && hosts_file()? != before
    {
        return Err("/etc/hosts changed across the run".to_owned());
    }
    drop(holder);
    drop(ext_force);
    drop(tls);
    if let Some(audit) = audit {
        audit.after()?;
    }
    for prior in standing {
        if prior.is_dir() {
            let _ = fs::remove_dir_all(&prior);
        }
    }
    let want = case.exit.ok_or("an exec case names exit=")?;
    match output.status.code() {
        Some(code) if code == want => {}
        other => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            return Err(format!(
                "exit {other:?}, want {want}; stderr {stderr:?}, stdout {stdout:?}"
            ));
        }
    }
    if case.profiles_clean {
        let profiles = state.join("webprobe").join("profiles");
        let left: Vec<String> = fs::read_dir(&profiles)
            .map(|entries| {
                entries
                    .flatten()
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        if !left.is_empty() {
            return Err(format!(
                "the profile tree holds {} after the run: {}",
                left.len(),
                left.join(", ")
            ));
        }
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for code in &case.codes {
        // A step's code rides its record on stdout and the verdict's
        // reason; an infra code rides stderr. `a|b` is either of two, where
        // the browser decides which the case meets.
        if !code
            .split('|')
            .any(|code| stderr.contains(code) || stdout.contains(code))
        {
            return Err(format!(
                "neither stream names {code:?}; stderr {stderr:?}, stdout {stdout:?}"
            ));
        }
    }
    if !case.stderr_has.is_empty() && !stderr.contains(&case.stderr_has) {
        return Err(format!("stderr lacks {:?}: {stderr:?}", case.stderr_has));
    }
    stdout_tokens(case, &stdout)?;
    match case.format.as_str() {
        "json" => serde_json::from_str::<Value>(&stdout)
            .map_err(|e| format!("the json stdout does not parse: {e}"))?,
        "ndjson" => {
            for line in stdout.lines() {
                serde_json::from_str::<Value>(line)
                    .map_err(|e| format!("an ndjson line does not parse: {e}"))?;
            }
            let last = stdout
                .lines()
                .last()
                .ok_or("the ndjson stdout holds no line")?;
            let verdict: Value =
                serde_json::from_str(last).map_err(|e| format!("the ndjson line: {e}"))?;
            if verdict.get("type") != Some(&json!("verdict")) {
                return Err(format!("the last ndjson line is {verdict:?}"));
            }
            Value::Null
        }
        _ => Value::Null,
    };
    let runs = state.join("webprobe").join("runs");
    // A case whose own failure is persistence cannot judge the run tree
    // it failed to write: its verdict is the exit code and the named
    // code alone.
    if case.skip_record {
        println!("  {name}: exit {want}, run tree unwritten by design");
        return Ok(());
    }
    let record = run_record(&runs)?;
    let result = run_file(&runs, "result.json")?;
    if !case.run_json.is_empty() && !record.to_string().contains(&case.run_json) {
        return Err(format!("run.json lacks {:?}: {record}", case.run_json));
    }
    // A decided execution carries its summary; a refusal that ended
    // the run early (infra) carries none to count.
    let executed = executed_checks(&result);
    if let Some(want) = case.captures {
        check_captures(&record, &result, want)?;
    }
    if let (Some(want), Some(executed)) = (case.exit.filter(|e| *e == 0 || *e == 5), executed) {
        if want == 0 && executed < 1 && case.captures.is_none_or(|captured| captured < 1) {
            return Err(format!(
                "a passing run executed {executed} checks; result {result:?}"
            ));
        }
        // A check-based vacuity executes no check; an extract case
        // that names its captures is vacuous by those alone, and a
        // check beside it may run.
        if want == 5 && executed != 0 && case.captures.is_none() {
            return Err(format!(
                "a vacuous run executed {executed} checks; result {result:?}"
            ));
        }
    } else if case.exit == Some(0) || case.exit == Some(5) {
        return Err("the run tree names no executed checks".to_owned());
    }
    if case.exit == Some(0) {
        let steps = step_durations(&result);
        if let Some(zero) = steps.iter().find(|ms| **ms == 0) {
            return Err(format!(
                "a passing run recorded a zero-duration step ({zero} ms)"
            ));
        }
        if steps.is_empty() {
            return Err("a passing run recorded no step durations".to_owned());
        }
    }
    let record_exit = record
        .get("exit_code")
        .cloned()
        .ok_or("run.json names no exit_code")?;
    if record_exit != json!(want) {
        return Err(format!("run.json exit_code {record_exit:?} is not {want}"));
    }
    // The default light leg resolves the managed install: every light
    // run's record names it, its identity verified against the pinned
    // revision, speaking the light declaration. An explicit --light
    // override stands outside this witness.
    if light.is_empty() && record["browser"]["class"].as_str() == Some("light") {
        let launch = &record["browser"]["launch"];
        if !launch.is_null() {
            let (_, version) = managed("lightpanda")?;
            let browser = &record["browser"];
            if browser["source"].as_str() != Some("managed") {
                return Err(format!(
                    "a default light run resolved source {:?}, not the managed install",
                    browser["source"]
                ));
            }
            if browser["version"].as_str() != Some(version.as_str()) {
                return Err(format!(
                    "a default light run resolved version {:?}, not the managed {version:?}",
                    browser["version"]
                ));
            }
            let identity = &launch["identity"];
            if identity["verified"].as_bool() != Some(true) {
                return Err(format!(
                    "the default light identity {identity:?} claims no verification"
                ));
            }
            if identity["declaration"].as_str() != Some("light") {
                return Err(format!(
                    "the default light identity {identity:?} speaks not the light declaration"
                ));
            }
        }
    }
    if let Some(count) = case.serves {
        check_serves(&record, count)?;
    }
    if let Some(left) = &left {
        left.check()?;
    }
    if let Some(spec) = &case.meters {
        check_meters(&record, &result, spec)?;
    }
    if let Some(host) = &case.map_host {
        check_host_map(&record, host, page_port)?;
    }
    if let Some(host) = &case.tls_host {
        check_tls_host(&record, &runs, host, page_port, foreign.as_ref())?;
    }
    if case.serve_healthy {
        check_serve_health(&record)?;
    }
    if let Some(min) = case.har {
        check_har(&runs, &record, min, &case.har_has)?;
    }
    if case.browser_log {
        check_browser_log(&runs, &record, &case.browser_log_has)?;
    }
    if let Some(counts) = &case.audits {
        check_audits(&runs, &result, counts)?;
    }
    if let Some(sizes) = &case.bodies {
        check_bodies(&runs, &result, sizes)?;
    }
    check_capture_files(&runs, case, fixtures)?;
    if let Some(class) = &case.download_meta {
        check_download_meta(&result, class)?;
    }
    if case.cells.is_some() || case.cells_skipped.is_some() {
        check_cells(&result, case.cells, case.cells_skipped)?;
    }
    for (key, want) in &case.elisions {
        check_elision(&result, key, *want)?;
    }
    for limit in &case.limits {
        check_limit(&result, limit)?;
    }
    for want in &case.records {
        check_record(&result, want)?;
    }
    for secret in &case.secret {
        check_secret(secret, &output.stdout, &stderr, &runs)?;
    }
    println!(
        "  {name}: exit {want}, {:?} check(s) executed, stdout {} bytes",
        executed,
        output.stdout.len()
    );
    Ok(())
}

/// `/etc/hosts` as bytes, `None` where the host has none: the mapping
/// cases demand it stand byte for byte across a run.
fn hosts_file() -> Result<Option<Vec<u8>>, String> {
    match fs::read("/etc/hosts") {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("/etc/hosts: {error}")),
    }
}

/// The run record of a mapping case: exactly the one rule the case
/// passed, onto the page's port, and the launch argv carrying it after
/// the `*.localhost` rule; `none` demands no rule recorded or passed.
fn check_host_map(record: &Value, host: &str, port: u16) -> Result<(), String> {
    let argv: Vec<&str> = record["browser"]["launch"]["argv"]
        .as_array()
        .map(|argv| argv.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let rules: Vec<&str> = argv
        .iter()
        .filter_map(|arg| arg.strip_prefix("--host-resolver-rules="))
        .collect();
    if host == "none" {
        if !record["host_map"].is_null() {
            return Err(format!(
                "an unmapped run recorded host_map {}",
                record["host_map"]
            ));
        }
        if rules != ["MAP *.localhost 127.0.0.1"] {
            return Err(format!("an unmapped run launched with rules {rules:?}"));
        }
        return Ok(());
    }
    if !record["tls"].is_null() {
        return Err(format!(
            "a mapping run without --tls-host recorded tls {}",
            record["tls"]
        ));
    }
    let want = json!([{ "host": host, "address": "127.0.0.1", "port": port }]);
    if record["host_map"] != want {
        return Err(format!(
            "run.json host_map is {}, not {want}",
            record["host_map"]
        ));
    }
    let rule = format!("MAP *.localhost 127.0.0.1,MAP {host} 127.0.0.1:{port}");
    if rules != [rule.as_str()] {
        return Err(format!(
            "the launch carried rules {rules:?}, not [{rule:?}]"
        ));
    }
    Ok(())
}

/// The run record and tree of a TLS case: the `--map-host` rules as
/// given; one front for the hostname, relaying to the page's port from
/// a listener of its own; the launch resolving the hostname onto that
/// listener and pinning exactly the recorded SPKI hash, with no
/// blanket certificate switch; the run tree keeping the two public
/// certificates, whose leaf names exactly the hostname and hashes to
/// the pin (recomputed with openssl), and no private key anywhere; and
/// a front that refused nothing.
fn check_tls_host(
    record: &Value,
    runs: &Path,
    host: &str,
    upstream: u16,
    foreign: Option<&(String, u16)>,
) -> Result<(), String> {
    let mut want = vec![json!({ "host": host, "address": "127.0.0.1", "port": upstream })];
    if let Some((other, port)) = foreign {
        want.push(json!({ "host": other, "address": "127.0.0.1", "port": port }));
    }
    if record["host_map"] != json!(want) {
        return Err(format!(
            "run.json host_map is {}, not {}",
            record["host_map"],
            json!(want)
        ));
    }
    let tls = &record["tls"];
    if tls["hosts"] != json!([host]) || tls["private_keys"] != json!("memory") {
        return Err(format!("run.json tls is {tls}"));
    }
    let fronts = tls["fronts"].as_array().cloned().unwrap_or_default();
    let [front] = &fronts[..] else {
        return Err(format!("run.json tls names fronts {}", tls["fronts"]));
    };
    if front["host"] != json!(host) || front["upstream"] != json!(format!("127.0.0.1:{upstream}")) {
        return Err(format!("run.json tls front is {front}"));
    }
    let listen = front["listen"]
        .as_str()
        .and_then(|listen| listen.strip_prefix("127.0.0.1:"))
        .and_then(|port| port.parse::<u16>().ok())
        .filter(|port| *port != upstream)
        .ok_or_else(|| format!("the front listens on {}", front["listen"]))?;
    let spki = tls["spki_sha256"]
        .as_str()
        .ok_or("run.json tls names no spki_sha256")?;
    let argv: Vec<&str> = record["browser"]["launch"]["argv"]
        .as_array()
        .map(|argv| argv.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let rules: Vec<&str> = argv
        .iter()
        .filter_map(|arg| arg.strip_prefix("--host-resolver-rules="))
        .collect();
    let mut rule = format!("MAP *.localhost 127.0.0.1,MAP {host} 127.0.0.1:{listen}");
    if let Some((other, port)) = foreign {
        rule.push_str(&format!(",MAP {other} 127.0.0.1:{port}"));
    }
    if rules != [rule.as_str()] {
        return Err(format!(
            "the launch carried rules {rules:?}, not [{rule:?}]"
        ));
    }
    let trust: Vec<&str> = argv
        .iter()
        .copied()
        .filter(|arg| arg.starts_with("--ignore-certificate-errors"))
        .collect();
    let pin = format!("--ignore-certificate-errors-spki-list={spki}");
    if trust != [pin.as_str()] {
        return Err(format!(
            "the launch carried certificate switches {trust:?}, not [{pin:?}]"
        ));
    }
    let record_path = run_text_path(runs, "run.json")?;
    let tree = record_path
        .parent()
        .ok_or("the run record has no directory")?;
    let file = tree.join(
        tls["certificates"]
            .as_str()
            .ok_or("run.json tls names no certificates file")?,
    );
    let pem = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    if pem.matches("-----BEGIN CERTIFICATE-----").count() != 2 {
        return Err(format!(
            "{} holds {pem:?}, not two certificates",
            file.display()
        ));
    }
    let public = openssl(&["x509", "-pubkey", "-noout", "-in"], Some(&file), None)?;
    let der = openssl(&["pkey", "-pubin", "-outform", "der"], None, Some(&public))?;
    let digest = openssl(&["dgst", "-sha256", "-binary"], None, Some(&der))?;
    let encoded = openssl(&["base64", "-A"], None, Some(&digest))?;
    let recomputed = String::from_utf8_lossy(&encoded).trim().to_owned();
    if recomputed != spki {
        return Err(format!(
            "the leaf's SPKI hashes to {recomputed:?}, the record pins {spki:?}"
        ));
    }
    let names = openssl(
        &["x509", "-noout", "-ext", "subjectAltName", "-in"],
        Some(&file),
        None,
    )?;
    let names: Vec<String> = String::from_utf8_lossy(&names)
        .split([',', '\n'])
        .map(str::trim)
        .filter(|name| name.starts_with("DNS:") || name.starts_with("IP"))
        .map(str::to_owned)
        .collect();
    if names != [format!("DNS:{host}")] {
        return Err(format!("the leaf names {names:?}, not exactly {host}"));
    }
    if let Some(found) = private_key_in(tree) {
        return Err(format!("{} holds a private key", found.display()));
    }
    let traffic = &tls["traffic"];
    if traffic["connections"].as_u64().unwrap_or(0) < 1 || traffic["refused"] != json!(0) {
        return Err(format!("the front's traffic is {traffic}"));
    }
    Ok(())
}

/// The first file under `dir` that holds a PEM private key.
fn private_key_in(dir: &Path) -> Option<PathBuf> {
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = private_key_in(&path) {
                return Some(found);
            }
        } else if fs::read(&path)
            .is_ok_and(|bytes| bytes.windows(11).any(|window| window == b"PRIVATE KEY"))
        {
            return Some(path);
        }
    }
    None
}

/// `/usr/bin/openssl ARGS [FILE]`, fed `input` on stdin when given:
/// its stdout, or the failure named.
fn openssl(args: &[&str], file: Option<&Path>, input: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let mut command = Command::new("/usr/bin/openssl");
    command.args(args);
    if let Some(file) = file {
        command.arg(file);
    }
    command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| format!("openssl {}: {e}", args.join(" ")))?;
    if let Some(input) = input {
        let mut stdin = child.stdin.take().ok_or("openssl's stdin is not piped")?;
        stdin
            .write_all(input)
            .map_err(|e| format!("openssl {}: {e}", args.join(" ")))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("openssl {}: {e}", args.join(" ")))?;
    if !output.status.success() {
        return Err(format!(
            "openssl {} exited {:?}: {}",
            args.join(" "),
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
}

/// The matrix cells the summary recorded: every cell of the fan-out,
/// with this many declared skipped.
fn check_cells(result: &Value, cells: Option<i64>, skipped: Option<i64>) -> Result<(), String> {
    let elisions = result
        .get("verdict")
        .and_then(|verdict| verdict.get("summary"))
        .and_then(|summary| summary.get("elisions"))
        .ok_or("the result names no summary elisions")?;
    let counted = |key: &str| {
        elisions
            .get(key)
            .and_then(Value::as_i64)
            .ok_or_else(|| format!("the summary elisions name no {key}"))
    };
    if let Some(want) = cells
        && counted("cells")? != want
    {
        return Err(format!(
            "the summary recorded {} cells, want {want}",
            counted("cells")?
        ));
    }
    if let Some(want) = skipped
        && counted("cells_skipped")? != want
    {
        return Err(format!(
            "the summary declared {} skipped cells, want {want}",
            counted("cells_skipped")?
        ));
    }
    Ok(())
}

/// One elision count the summary must record.
fn check_elision(result: &Value, key: &str, want: i64) -> Result<(), String> {
    let counted = result
        .get("verdict")
        .and_then(|verdict| verdict.get("summary"))
        .and_then(|summary| summary.get("elisions"))
        .and_then(|elisions| elisions.get(key))
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("the summary elisions name no {key}"))?;
    if counted != want {
        return Err(format!("the summary recorded {key} {counted}, want {want}"));
    }
    Ok(())
}

/// One limitation the summary must declare.
fn check_limit(result: &Value, limit: &str) -> Result<(), String> {
    let declared = result
        .get("verdict")
        .and_then(|verdict| verdict.get("summary"))
        .and_then(|summary| summary.get("limits"))
        .and_then(Value::as_array)
        .ok_or("the result names no summary limits")?;
    if !declared.iter().any(|held| held.as_str() == Some(limit)) {
        return Err(format!("the summary limits lack {limit:?}: {declared:?}"));
    }
    Ok(())
}

/// Exactly one step record ends its path in the entry's suffix, with
/// the status and observed text the entry names.
fn check_record(result: &Value, want: &str) -> Result<(), String> {
    let mut parts = want.splitn(3, '|');
    let (Some(suffix), Some(status)) = (parts.next(), parts.next()) else {
        return Err(format!("records= entry {want:?} names no status"));
    };
    let observed = parts.next().map(|text| text.replace('~', " "));
    let tail = format!("/{suffix}");
    let mut found = Vec::new();
    fn visit<'a>(value: &'a Value, tail: &str, found: &mut Vec<&'a Value>) {
        match value {
            Value::Object(map) => {
                if map.get("type").and_then(Value::as_str) == Some("step")
                    && map
                        .get("path")
                        .and_then(Value::as_str)
                        .is_some_and(|path| path.ends_with(tail))
                {
                    found.push(value);
                }
                for (_, inner) in map {
                    visit(inner, tail, found);
                }
            }
            Value::Array(items) => {
                for item in items {
                    visit(item, tail, found);
                }
            }
            _ => {}
        }
    }
    visit(result, &tail, &mut found);
    let [step] = found.as_slice() else {
        return Err(format!(
            "{} step records end in {tail:?}, want exactly one: {found:?}",
            found.len()
        ));
    };
    if step.get("status").and_then(Value::as_str) != Some(status) {
        return Err(format!(
            "the record at {tail:?} is not {status:?}: {step:?}"
        ));
    }
    if let Some(observed) = observed
        && step.get("observed").and_then(Value::as_str) != Some(observed.as_str())
    {
        return Err(format!(
            "the record at {tail:?} did not observe {observed:?}: {step:?}"
        ));
    }
    Ok(())
}

/// No byte of the secret may appear in the streams or the run tree.
fn check_secret(secret: &str, stdout: &[u8], stderr: &str, runs: &Path) -> Result<(), String> {
    let needle = secret.as_bytes();
    let mut problems = Vec::new();
    if stdout.windows(needle.len().max(1)).any(|w| w == needle) {
        problems.push("stdout holds secret bytes".to_owned());
    }
    if stderr.contains(secret) {
        problems.push("stderr holds secret bytes".to_owned());
    }
    let mut stack = vec![runs.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(bytes) = fs::read(&path)
                && bytes.windows(needle.len().max(1)).any(|w| w == needle)
            {
                problems.push(format!("{} holds secret bytes", path.display()));
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// The browser's own output: `logs/browser.log` in the run tree,
/// declared in `run.json` under `browser_log` by its path, the sha256
/// and byte length it holds, the bytes the browser wrote and whether
/// the cap cut them; and every `has` text in it.
fn check_browser_log(runs: &Path, record: &Value, has: &[String]) -> Result<(), String> {
    let declared = record
        .get("browser_log")
        .filter(|log| log.is_object())
        .ok_or("run.json declares no browser_log")?;
    if declared["path"] != json!("logs/browser.log") {
        return Err(format!("run.json browser_log path is {}", declared["path"]));
    }
    let path = run_text_path(runs, "browser.log")?;
    if !path.parent().is_some_and(|dir| dir.ends_with("logs")) {
        return Err(format!("{} is not under the run's logs/", path.display()));
    }
    let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let sha256 = hex_sha256(&bytes);
    if declared["sha256"] != json!(sha256) {
        return Err(format!(
            "run.json browser_log sha256 {} is not the file's {sha256}",
            declared["sha256"]
        ));
    }
    if declared["bytes"] != json!(bytes.len()) {
        return Err(format!(
            "run.json browser_log bytes {} is not the file's {}",
            declared["bytes"],
            bytes.len()
        ));
    }
    let written = declared["written_bytes"]
        .as_u64()
        .ok_or("run.json browser_log names no written_bytes")?;
    let truncated = declared["truncated"]
        .as_bool()
        .ok_or("run.json browser_log names no truncated flag")?;
    // The cap cuts only past its bytes; redaction changes the length
    // kept, so the bytes written are judged against the cap alone.
    if truncated != (written > BROWSER_LOG_MAX_BYTES) {
        return Err(format!(
            "run.json browser_log says truncated {truncated} of {written} bytes written, \
             against a cap of {BROWSER_LOG_MAX_BYTES}"
        ));
    }
    let text = String::from_utf8_lossy(&bytes);
    for want in has {
        if !text.contains(want.as_str()) {
            return Err(format!("logs/browser.log lacks {want:?}: {text:?}"));
        }
    }
    Ok(())
}

/// The `har` header's declared artifact: one HAR in `net/`, its every
/// entry a request with a url and a response status, and `run.json`
/// declaring it.
fn check_har(runs: &Path, record: &Value, min: i64, wants: &[String]) -> Result<(), String> {
    let har = run_file(runs, "har.har").map_err(|why| format!("net/har.har: {why}"))?;
    let entries = har
        .pointer("/log/entries")
        .and_then(Value::as_array)
        .ok_or("net/har.har names no log.entries")?;
    if (entries.len() as i64) < min {
        return Err(format!(
            "net/har.har holds {} entries, want at least {min}",
            entries.len()
        ));
    }
    for entry in entries {
        let url = entry
            .pointer("/request/url")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if url.is_empty() {
            return Err("a HAR entry names no request url".to_owned());
        }
        match entry.pointer("/response/status").and_then(Value::as_i64) {
            Some(status) if (0..1000).contains(&status) => {}
            other => {
                return Err(format!(
                    "the HAR entry for {url:?} carries response status {other:?}"
                ));
            }
        }
    }
    let mut left = entries.iter();
    for want in wants {
        if !left.any(|entry| har_entry_is(entry, want)) {
            return Err(format!(
                "net/har.har has no entry {want:?} there: {entries:?}"
            ));
        }
    }
    if record.pointer("/har/path").and_then(Value::as_str) != Some("net/har.har") {
        return Err(format!("run.json declares no har artifact: {record:?}"));
    }
    Ok(())
}

/// Whether a HAR entry is the one a `har-has=` value describes.
fn har_entry_is(entry: &Value, want: &str) -> bool {
    let mut words = want.split(' ');
    let status = entry["response"]["status"].to_string();
    let url = entry["request"]["url"].as_str().unwrap_or_default();
    words.next() == Some(status.as_str())
        && words.next().is_some_and(|path| url.ends_with(path))
        && words.all(|word| {
            let Some((name, value)) = word.split_once('=') else {
                return false;
            };
            if name == "size" {
                return entry["response"]["content"]["size"].as_i64() == value.parse().ok();
            }
            ["request", "response"].iter().any(|side| {
                entry[side]["headers"].as_array().is_some_and(|headers| {
                    headers.iter().any(|header| {
                        header["name"]
                            .as_str()
                            .is_some_and(|held| held.eq_ignore_ascii_case(name))
                            && header["value"] == value
                    })
                })
            })
        })
}

/// The run tree's saved `http` bodies match the `http-body` artifacts
/// the steps declared, file for file and digest for digest, each of the
/// byte length the row names.
fn check_bodies(runs: &Path, result: &Value, sizes: &[usize]) -> Result<(), String> {
    let declared = declared_artifacts(result, "http-body");
    let mut present = Vec::new();
    for run in fs::read_dir(runs).map_err(|e| format!("{}: {e}", runs.display()))? {
        let dir = run.map_err(|e| e.to_string())?.path().join("net");
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            let path = entry.map_err(|e| e.to_string())?.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned();
            if name.ends_with(".body") {
                present.push((format!("net/{name}"), path));
            }
        }
    }
    present.sort();
    let names: Vec<&str> = present.iter().map(|(rel, _)| rel.as_str()).collect();
    let wanted: Vec<&str> = declared.iter().map(|(rel, _)| rel.as_str()).collect();
    if names != wanted {
        return Err(format!(
            "net/ holds bodies {names:?}, but the steps declared {wanted:?}"
        ));
    }
    let mut seen = Vec::new();
    for ((rel, path), (_, sha)) in present.iter().zip(&declared) {
        let bytes = fs::read(path).map_err(|e| format!("{rel}: {e}"))?;
        let digest = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        if &digest != sha {
            return Err(format!(
                "{rel} digests {digest}, but its step declared {sha}"
            ));
        }
        seen.push(bytes.len());
    }
    if seen != sizes {
        return Err(format!("saved body sizes {seen:?}, want {sizes:?}"));
    }
    Ok(())
}

/// The `download` artifacts: digest, length and source url on both
/// classes, the suggested name on full only.
fn check_download_meta(result: &Value, class: &str) -> Result<(), String> {
    fn visit<'a>(value: &'a Value, out: &mut Vec<&'a serde_json::Map<String, Value>>) {
        match value {
            Value::Object(map) => {
                // An artifact carries its path; a capture record of the
                // same kind names only its run-tree `rel`.
                if map.get("kind").and_then(Value::as_str) == Some("download")
                    && map.contains_key("path")
                {
                    out.push(map);
                }
                map.values().for_each(|inner| visit(inner, out));
            }
            Value::Array(items) => items.iter().for_each(|item| visit(item, out)),
            _ => {}
        }
    }
    let mut found = Vec::new();
    visit(result, &mut found);
    if found.is_empty() {
        return Err("the records declare no download artifact".to_owned());
    }
    for map in found {
        let sha = map
            .get("sha256")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("a download artifact lacks its sha256: {map:?}"));
        }
        if map
            .get("bytes")
            .and_then(Value::as_u64)
            .is_none_or(|n| n == 0)
        {
            return Err(format!("a download artifact lacks its bytes: {map:?}"));
        }
        // The light engine announces no download, so it names neither.
        let url = map.get("url").and_then(Value::as_str);
        let name = map.get("suggested_name").and_then(Value::as_str);
        match (class, url, name) {
            ("full", Some(url), Some(name))
                if url.contains("/data/payload") && name.starts_with("payload") => {}
            ("light", None, None) => {}
            _ => {
                return Err(format!(
                    "a {class} download names url {url:?} and suggests {name:?}"
                ));
            }
        }
    }
    Ok(())
}

/// `key=A:B,C:D` option pairs, split at the first `sep` of each.
fn split_pairs(options: &[String], key: &str, sep: char) -> Vec<(String, String)> {
    options
        .iter()
        .find_map(|o| o.strip_prefix(key))
        .map(|list| {
            list.split(',')
                .filter_map(|pair| pair.split_once(sep))
                .map(|(a, b)| (a.to_owned(), b.replace("%20", " ")))
                .collect()
        })
        .unwrap_or_default()
}

/// A valid HTML page of exactly `size` bytes: a marker paragraph, then a
/// comment of filler lines.
fn generated_page(size: usize) -> Vec<u8> {
    let head = "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>generated</title></head>\n<body><p id=\"x\">big-marker</p>\n<!--";
    let tail = "-->\n</body></html>\n";
    let mut out = String::from(head);
    let filler = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\n";
    while out.len() + tail.len() + filler.len() <= size {
        out.push_str(filler);
    }
    while out.len() + tail.len() < size {
        out.push('.');
    }
    out.push_str(tail);
    out.into_bytes()
}

fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The saved capture files of the run tree against `captures.ndjson`:
/// the files present are exactly the ones the case names, each declared
/// there with its own digest and byte length, and the file contents
/// meet the case's needles and golden files.
fn check_capture_files(runs: &Path, case: &Case, fixtures: &Path) -> Result<(), String> {
    let wants_files = case.capture_files.is_some()
        || !case.capture_manifest.is_empty()
        || case.result_max.is_some();
    if !wants_files {
        return Ok(());
    }
    let manifest = run_text(runs, "captures.ndjson")?;
    let mut entries = Vec::new();
    for line in manifest.lines().filter(|line| !line.trim().is_empty()) {
        let entry: Value =
            serde_json::from_str(line).map_err(|e| format!("captures.ndjson: {e}"))?;
        entries.push(entry);
    }
    let result_path = run_text_path(runs, "result.json")?;
    let run_dir = result_path
        .parent()
        .ok_or("result.json has no directory")?
        .to_path_buf();
    if let Some(max) = case.result_max {
        let size = fs::metadata(&result_path).map_err(|e| e.to_string())?.len() as usize;
        if size >= max {
            return Err(format!("result.json is {size} bytes, want under {max}"));
        }
        let result = run_file(runs, "result.json")?;
        fn previews(value: &Value, out: &mut Vec<usize>) {
            match value {
                Value::Object(map) => {
                    for (key, inner) in map {
                        if key == "observed"
                            && let Some(text) = inner.as_str()
                        {
                            out.push(text.len());
                        }
                        previews(inner, out);
                    }
                }
                Value::Array(items) => items.iter().for_each(|item| previews(item, out)),
                _ => {}
            }
        }
        let mut lengths = Vec::new();
        previews(&result, &mut lengths);
        if let Some(long) = lengths.iter().find(|len| **len >= 1024) {
            return Err(format!("a step preview is {long} bytes, want under 1024"));
        }
    }
    let captures_dir = run_dir.join("captures");
    let mut present: Vec<String> = fs::read_dir(&captures_dir)
        .map(|dir| {
            dir.flatten()
                .map(|entry| format!("captures/{}", entry.file_name().to_string_lossy()))
                .collect()
        })
        .unwrap_or_default();
    present.sort();
    if let Some(wanted) = &case.capture_files {
        let mut wanted = wanted.clone();
        wanted.sort();
        if present != wanted {
            return Err(format!("captures/ holds {present:?}, want {wanted:?}"));
        }
    }
    for rel in &present {
        let bytes = fs::read(run_dir.join(rel)).map_err(|e| format!("{rel}: {e}"))?;
        let declared = entries
            .iter()
            .find(|entry| entry["rel"].as_str() == Some(rel))
            .ok_or_else(|| format!("captures.ndjson declares no {rel}"))?;
        let digest = hex_sha256(&bytes);
        if declared["sha256"].as_str() != Some(&digest) {
            return Err(format!(
                "{rel} digests {digest}, captures.ndjson says {}",
                declared["sha256"]
            ));
        }
        if declared["bytes"].as_u64() != Some(bytes.len() as u64) {
            return Err(format!(
                "{rel} is {} bytes, captures.ndjson says {}",
                bytes.len(),
                declared["bytes"]
            ));
        }
    }
    for (name, how) in &case.capture_manifest {
        let entry = entries
            .iter()
            .find(|entry| entry["name"].as_str() == Some(name))
            .ok_or_else(|| format!("captures.ndjson lists no capture {name:?}"))?;
        let saved = !entry["rel"].is_null();
        if saved != (how == "saved") {
            return Err(format!("capture {name:?} is {entry}, want {how}"));
        }
    }
    let file = |rel: &str| -> Result<Vec<u8>, String> {
        fs::read(run_dir.join(rel)).map_err(|e| format!("{rel}: {e}"))
    };
    for (rel, min) in &case.capture_min {
        let min: usize = min.parse().map_err(|_| format!("capture-min {min:?}"))?;
        let len = file(rel)?.len();
        if len < min {
            return Err(format!("{rel} is {len} bytes, want at least {min}"));
        }
    }
    for (rel, text) in &case.capture_has {
        if !String::from_utf8_lossy(&file(rel)?).contains(text.as_str()) {
            return Err(format!("{rel} lacks {text:?}"));
        }
    }
    for (rel, text) in &case.capture_lacks {
        if String::from_utf8_lossy(&file(rel)?).contains(text.as_str()) {
            return Err(format!("{rel} holds {text:?}"));
        }
    }
    for (rel, text) in &case.capture_starts {
        if !String::from_utf8_lossy(&file(rel)?).starts_with(text.as_str()) {
            return Err(format!("{rel} does not start with {text:?}"));
        }
    }
    for (rel, golden) in &case.capture_golden {
        let want = fs::read(fixtures.join("golden").join(golden))
            .map_err(|e| format!("golden/{golden}: {e}"))?;
        let got = file(rel)?;
        if got != want {
            return Err(format!(
                "{rel} differs from golden/{golden}: got {:?}",
                String::from_utf8_lossy(&got)
            ));
        }
    }
    Ok(())
}

/// Every artifact of one kind the records declare, as (rel, sha256),
/// sorted and deduplicated by rel.
fn declared_artifacts(result: &Value, kind: &str) -> Vec<(String, String)> {
    fn visit(value: &Value, kind: &str, declared: &mut Vec<(String, String)>) {
        match value {
            Value::Object(map) => {
                if map.get("kind").and_then(Value::as_str) == Some(kind)
                    && let (Some(rel), Some(sha)) = (
                        map.get("rel").and_then(Value::as_str),
                        map.get("sha256").and_then(Value::as_str),
                    )
                    && !declared.iter().any(|(r, _)| r == rel)
                {
                    declared.push((rel.to_owned(), sha.to_owned()));
                }
                for (_, inner) in map {
                    visit(inner, kind, declared);
                }
            }
            Value::Array(items) => {
                for item in items {
                    visit(item, kind, declared);
                }
            }
            _ => {}
        }
    }
    let mut declared = Vec::new();
    visit(result, kind, &mut declared);
    declared.sort();
    declared
}

/// The run tree's `axe` record files match the `axe` artifacts the
/// steps declared, file for file and digest for digest; an undeclared
/// or missing file fails.
fn check_audits(runs: &Path, result: &Value, counts: &[usize]) -> Result<(), String> {
    let mut declared = Vec::new();
    fn visit(value: &Value, declared: &mut Vec<(String, String)>) {
        match value {
            Value::Object(map) => {
                if map.get("kind").and_then(Value::as_str) == Some("axe")
                    && let (Some(rel), Some(sha)) = (
                        map.get("rel").and_then(Value::as_str),
                        map.get("sha256").and_then(Value::as_str),
                    )
                    && !declared.iter().any(|(r, _)| r == rel)
                {
                    declared.push((rel.to_owned(), sha.to_owned()));
                }
                for (_, inner) in map {
                    visit(inner, declared);
                }
            }
            Value::Array(items) => {
                for item in items {
                    visit(item, declared);
                }
            }
            _ => {}
        }
    }
    visit(result, &mut declared);
    declared.sort();
    let mut present = Vec::new();
    for run in fs::read_dir(runs).map_err(|e| format!("{}: {e}", runs.display()))? {
        let dir = run.map_err(|e| e.to_string())?.path().join("audits");
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            let path = entry.map_err(|e| e.to_string())?.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned();
            present.push((format!("audits/{name}"), path));
        }
    }
    present.sort();
    let names: Vec<&str> = present.iter().map(|(rel, _)| rel.as_str()).collect();
    let wanted: Vec<&str> = declared.iter().map(|(rel, _)| rel.as_str()).collect();
    if names != wanted {
        return Err(format!(
            "audits/ holds {names:?}, but the steps declared {wanted:?}"
        ));
    }
    let mut seen = Vec::new();
    for ((rel, path), (_, sha)) in present.iter().zip(&declared) {
        let bytes = fs::read(path).map_err(|e| format!("{rel}: {e}"))?;
        let digest = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        if &digest != sha {
            return Err(format!(
                "{rel} digests {digest}, but its step declared {sha}"
            ));
        }
        let records: Value = serde_json::from_slice(&bytes).map_err(|e| format!("{rel}: {e}"))?;
        let violations = records
            .get("violations")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{rel} names no violations list"))?;
        for violation in violations {
            for field in ["rule", "impact", "help", "url", "target", "html"] {
                if violation.get(field).and_then(Value::as_str).is_none() {
                    return Err(format!("{rel}: a violation lacks {field}: {violation}"));
                }
            }
        }
        seen.push(violations.len());
    }
    if seen != counts {
        return Err(format!("audit violation counts {seen:?}, want {counts:?}"));
    }
    Ok(())
}

/// A command serve's record: the executable webprobe spawned, the
/// health path it waited on, and the first-healthy duration it
/// recorded — a health wait that left no duration never happened.
fn check_serve_health(record: &Value) -> Result<(), String> {
    let serves = record
        .get("serves")
        .and_then(Value::as_array)
        .ok_or("run.json carries no serves")?;
    if serves.is_empty() {
        return Err("run.json names no serve".to_owned());
    }
    for serve in serves {
        serve
            .get("command")
            .and_then(Value::as_str)
            .ok_or("a serve names no command")?;
        serve
            .get("health")
            .and_then(Value::as_str)
            .ok_or("a serve names no health path")?;
        let healthy_ms = serve
            .get("healthy_ms")
            .and_then(Value::as_i64)
            .ok_or("a serve records no first-healthy duration")?;
        if healthy_ms < 0 {
            return Err(format!("healthy_ms {healthy_ms} is negative"));
        }
    }
    Ok(())
}

/// What run.json's serve records must hold, and what must be gone once
/// the run ended: origins on `*.localhost` ports below the ephemeral
/// window, children in the grant's scope, and no listener left.
/// A session's wall time is partitioned: `ready` plus every `result`
/// plus the tail after the last result is the summary's whole, and the
/// same holds for the CPU time. A command's queue wait is zero, its
/// command wall time inside its scope, and its charge exact.
fn check_partition(
    ready: Option<&Value>,
    results: &[Value],
    summary: Option<&Value>,
    commands: usize,
) -> Result<(), String> {
    let ready = ready.ok_or("ready carries no meters")?;
    let summary = summary.ok_or("summary carries no meters")?;
    if results.len() != commands {
        return Err(format!(
            "{} of {commands} results carry meters",
            results.len()
        ));
    }
    let field = |meters: &Value, key: &str| -> Result<u64, String> {
        meters
            .get(key)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("meters.{key} is not a number in {meters}"))
    };
    let mut wall = field(ready, "browser_wall_ms")?;
    for meters in results {
        let scope = field(meters, "browser_wall_ms")?;
        wall += scope;
        if field(meters, "queued_ms")? != 0 || field(meters, "queue_bypassed")? != 0 {
            return Err(format!("a command scope has a queue wait: {meters}"));
        }
        if field(meters, "command_wall_ms")? > scope {
            return Err(format!("a command outlasts its scope: {meters}"));
        }
        let mem = meters["reservation"]["mem_mib"].as_u64().unwrap_or(0);
        if field(meters, "mem_mib_ms")? != mem * scope {
            return Err(format!("a command's charge is not exact: {meters}"));
        }
    }
    let whole = field(summary, "browser_wall_ms")?;
    if wall > whole {
        return Err(format!(
            "the scopes sum to {wall} ms, past the whole {whole}"
        ));
    }
    if let (Some(first), Some(whole)) = (ready["cpu_usec"].as_u64(), summary["cpu_usec"].as_u64()) {
        let spent: u64 = results.iter().filter_map(|m| m["cpu_usec"].as_u64()).sum();
        if first + spent > whole {
            return Err(format!(
                "the scopes' CPU {} exceeds the whole {whole}",
                first + spent
            ));
        }
    }
    // Network and `http` step counters partition the same way: each
    // scope's share is a difference of cumulative readings.
    for (path, key) in [
        ("net", "requests"),
        ("net", "bytes_in"),
        ("http_step", "requests"),
        ("http_step", "bytes_in"),
    ] {
        let part = |meters: &Value| meters[path][key].as_u64();
        if let (Some(first), Some(total)) = (part(ready), part(summary)) {
            let spent: u64 = results.iter().filter_map(part).sum();
            if first + spent > total {
                return Err(format!(
                    "{path}.{key}: the scopes sum to {}, past the whole {total}",
                    first + spent
                ));
            }
        }
    }
    let commands_wall: u64 = results
        .iter()
        .filter_map(|meters| meters["command_wall_ms"].as_u64())
        .sum();
    if field(summary, "command_wall_ms")? != commands_wall {
        return Err("the summary's command wall time is not the commands' sum".to_owned());
    }
    Ok(())
}

/// The run's meters (`run.json` and the summary alike), judged against
/// what the case's page is known to cost.
fn check_meters(record: &Value, result: &Value, spec: &str) -> Result<(), String> {
    let meters = record
        .get("meters")
        .filter(|meters| meters.is_object())
        .ok_or("run.json carries no meters object")?;
    let summary = result
        .get("verdict")
        .and_then(|verdict| verdict.get("summary"))
        .and_then(|summary| summary.get("meters"));
    if summary != Some(meters) {
        return Err("the summary's meters differ from run.json's".to_owned());
    }
    let number = |value: &Value, path: &[&str]| -> Result<u64, String> {
        path.iter()
            .try_fold(value, |at, key| at.get(*key))
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("meters.{} is not a number", path.join(".")))
    };
    // The charge, in every class: exact product of two integers.
    let wall = number(meters, &["browser_wall_ms"])?;
    let mem = number(meters, &["reservation", "mem_mib"])?;
    let charge = number(meters, &["mem_mib_ms"])?;
    if charge != mem * wall {
        return Err(format!("mem_mib_ms {charge} is not {mem} * {wall}"));
    }
    let mut parts = spec.split(':');
    match parts.next() {
        Some("light") => {
            if !meters["net"].is_null() || meters["net_counted"] != "unavailable" {
                return Err(format!(
                    "a light run's net is {} counted {}",
                    meters["net"], meters["net_counted"]
                ));
            }
        }
        Some("net") => {
            let want = |part: Option<&str>| {
                part.and_then(|text| text.parse::<u64>().ok())
                    .ok_or_else(|| format!("meters={spec} is not net:REQUESTS:BYTES_IN"))
            };
            let requests = want(parts.next())?;
            let bytes = want(parts.next())?;
            if meters["net_counted"] != "cdp-network-events" {
                return Err(format!("net_counted is {}", meters["net_counted"]));
            }
            let seen = number(meters, &["net", "requests"])?;
            if seen != requests {
                return Err(format!("net.requests is {seen}, want exactly {requests}"));
            }
            let received = number(meters, &["net", "bytes_in"])?;
            if received.abs_diff(bytes) * 20 > bytes {
                return Err(format!(
                    "net.bytes_in is {received}, want {bytes} within 5%"
                ));
            }
            let origins = meters["net"]["by_origin"]
                .as_array()
                .ok_or("net.by_origin is not a list")?;
            let summed: u64 = origins
                .iter()
                .filter_map(|origin| origin["bytes_in"].as_u64())
                .sum();
            if summed != received {
                return Err(format!("by_origin sums {summed} bytes, net has {received}"));
            }
        }
        Some("http") => {
            let want = |part: Option<&str>| {
                part.and_then(|text| text.parse::<u64>().ok())
                    .ok_or_else(|| format!("meters={spec} is not http:REQUESTS:BYTES_MIN"))
            };
            let requests = want(parts.next())?;
            let minimum = want(parts.next())?;
            let seen = number(meters, &["http_step", "requests"])?;
            if seen != requests {
                return Err(format!("http_step.requests is {seen}, want {requests}"));
            }
            let received = number(meters, &["http_step", "bytes_in"])?;
            if received < minimum || received > minimum + minimum / 20 {
                return Err(format!(
                    "http_step.bytes_in is {received}, want {minimum} to +5%"
                ));
            }
        }
        _ => return Err(format!("meters={spec} is not net, http or light")),
    }
    Ok(())
}

/// The browser trees earlier runs left under a state directory.
struct LeftTrees {
    all: PathBuf,
    _held: fs::File,
}

impl LeftTrees {
    fn beside(state: &Path) -> Result<Self, String> {
        let all = state.join("webprobe").join("profiles");
        let tree = |name: &str| -> Result<PathBuf, String> {
            let home = all.join(name).join("home");
            fs::create_dir_all(&home).map_err(|e| format!("{}: {e}", home.display()))?;
            Ok(all.join(name).join("run.lock"))
        };
        let lock =
            |path: PathBuf| fs::File::create(&path).map_err(|e| format!("{}: {e}", path.display()));
        drop(lock(tree("killed")?)?);
        tree("unlocked")?;
        let held = lock(tree("living")?)?;
        held.lock().map_err(|e| format!("living: {e}"))?;
        Ok(Self { all, _held: held })
    }

    fn check(&self) -> Result<(), String> {
        let mut names: Vec<String> = fs::read_dir(&self.all)
            .map_err(|e| format!("{}: {e}", self.all.display()))?
            .filter_map(|entry| Some(entry.ok()?.file_name().to_str()?.to_owned()))
            .collect();
        names.sort();
        if names != ["living", "unlocked"] {
            return Err(format!("the browser trees left are {names:?}"));
        }
        Ok(())
    }
}

fn check_serves(record: &Value, count: usize) -> Result<(), String> {
    let serves = record
        .get("serves")
        .and_then(Value::as_array)
        .ok_or("run.json carries no serves")?;
    if serves.len() != count {
        return Err(format!(
            "run.json names {} serve(s), want {count}",
            serves.len()
        ));
    }
    let grant_cgroup = record
        .get("grant")
        .and_then(|grant| grant.get("cgroup_path"))
        .and_then(Value::as_str)
        .ok_or("run.json names no grant cgroup")?
        .to_owned();
    for serve in serves {
        let port = serve
            .get("port")
            .and_then(Value::as_i64)
            .ok_or("a serve names no port")?;
        port_below_ephemeral(&format!("ws://127.0.0.1:{port}/"))?;
        let origin = serve
            .get("origin")
            .and_then(Value::as_str)
            .ok_or("a serve names no origin")?;
        let host = origin_host_of(origin)?;
        if !host.ends_with(".localhost") {
            return Err(format!("origin {origin:?} is not a *.localhost host"));
        }
        let cgroup = serve
            .get("cgroup")
            .and_then(Value::as_str)
            .ok_or("a serve names no cgroup")?;
        if cgroup != grant_cgroup {
            return Err(format!(
                "serve cgroup {cgroup:?} is not the grant's {grant_cgroup:?}"
            ));
        }
        port_refused(u16::try_from(port).map_err(|_| format!("port {port}"))?)?;
    }
    let rel = grant_cgroup.trim_start_matches('/');
    if Path::new("/sys/fs/cgroup").join(rel).exists() {
        return Err(format!("scope {grant_cgroup} outlived the run"));
    }
    Ok(())
}

/// One named record file under a run root, walked; more than one is a
/// failure, none is a failure.
fn run_file(root: &Path, name: &str) -> Result<Value, String> {
    let text = run_text(root, name)?;
    serde_json::from_str(&text).map_err(|e| format!("{name}: {e}"))
}

/// The one file named `name` under the runs root, as text.
fn run_text(root: &Path, name: &str) -> Result<String, String> {
    let one = run_text_path(root, name)?;
    fs::read_to_string(one).map_err(|e| e.to_string())
}

/// The path of the one file named `name` under the runs root.
fn run_text_path(root: &Path, name: &str) -> Result<PathBuf, String> {
    let mut found = Vec::new();
    fn walk(dir: &Path, name: &str, found: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, name, found);
            } else if path.file_name().is_some_and(|n| n == name) {
                found.push(path);
            }
        }
    }
    walk(root, name, &mut found);
    let [one] = &found[..] else {
        return Err(format!(
            "{} holds {} {name} files, want 1",
            root.display(),
            found.len()
        ));
    };
    Ok(one.clone())
}

/// The row's `stdout=` token must appear and its `stdout-lacks=` token
/// must not.
fn stdout_tokens(case: &Case, stdout: &str) -> Result<(), String> {
    if !case.stdout_has.is_empty() && !stdout.contains(&case.stdout_has) {
        return Err(format!("stdout lacks {:?}: {stdout:?}", case.stdout_has));
    }
    if !case.stdout_lacks.is_empty() && stdout.contains(&case.stdout_lacks) {
        return Err(format!(
            "stdout carries {:?}: {stdout:?}",
            case.stdout_lacks
        ));
    }
    Ok(())
}

/// The extraction tally of a run that declared `purpose extract`: the
/// summary and run.json agree on `captures_executed`, which equals what
/// the row names, and both name the purpose.
fn check_captures(record: &Value, result: &Value, want: i64) -> Result<(), String> {
    let summary = result
        .get("verdict")
        .and_then(|verdict| verdict.get("summary"))
        .ok_or("the result names no summary")?;
    let counted = summary
        .get("counts")
        .and_then(|counts| counts.get("captures_executed"))
        .and_then(Value::as_i64);
    if counted != Some(want) {
        return Err(format!(
            "the summary counts {counted:?} captures executed, want {want}"
        ));
    }
    if summary.get("purpose") != Some(&json!("extract")) {
        return Err(format!(
            "the summary names purpose {:?}, not extract",
            summary.get("purpose")
        ));
    }
    if record.get("captures_executed") != Some(&json!(want)) {
        return Err(format!(
            "run.json names captures_executed {:?}, want {want}",
            record.get("captures_executed")
        ));
    }
    if record.get("purpose") != Some(&json!("extract")) {
        return Err(format!(
            "run.json names purpose {:?}, not extract",
            record.get("purpose")
        ));
    }
    Ok(())
}

/// The executed-check count of a result document.
fn executed_checks(result: &Value) -> Option<i64> {
    result
        .get("verdict")?
        .get("summary")?
        .get("counts")?
        .get("checks")?
        .get("executed")?
        .as_i64()
}

/// Every executed step's duration in a result document: a step that
/// never ran records the zero time it took, and proves nothing.
fn step_durations(result: &Value) -> Vec<i64> {
    let mut found = Vec::new();
    fn visit(value: &Value, found: &mut Vec<i64>) {
        match value {
            Value::Object(map) => {
                if map.get("type").and_then(Value::as_str) == Some("step")
                    && map.get("status").and_then(Value::as_str) != Some("not-run")
                    && let Some(duration) = map.get("duration_ms")
                {
                    if let Some(ms) = duration.as_i64() {
                        found.push(ms);
                    }
                }
                for (_, inner) in map {
                    visit(inner, found);
                }
            }
            Value::Array(items) => {
                for item in items {
                    visit(item, found);
                }
            }
            _ => {}
        }
    }
    visit(result, &mut found);
    found
}

/// One running `webprobe run`: its stdout lines stream to a channel, so
/// a case can act the moment a step record appears mid-drive.
struct LiveRun {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    stderr: std::sync::mpsc::Receiver<String>,
}

impl LiveRun {
    /// Wait for the first stderr line that says the grant stands: the
    /// run is driving by then. stdout buffers until the run ends, so
    /// stderr — which carries the lease events — is the live channel.
    fn until_granted(&self) -> Result<(), String> {
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            match self.stderr.recv_timeout(Duration::from_millis(250)) {
                Ok(line) if line.contains("lease granted") => return Ok(()),
                Ok(_) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("the run's stderr ended before its grant".to_owned());
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
            if Instant::now() > until {
                return Err("no lease granted line within 60 s".to_owned());
            }
        }
    }

    /// The run's verdict: its exit status, and both streams whole.
    fn finish(mut self) -> Result<(Option<i32>, String, String), String> {
        let status = self.child.wait().map_err(|e| format!("the child: {e}"))?;
        let mut stdout = String::new();
        // The reader threads may trail the child's end.
        while let Ok(line) = self.lines.recv_timeout(Duration::from_secs(2)) {
            stdout.push_str(&line);
            stdout.push('\n');
        }
        let mut stderr = String::new();
        while let Ok(line) = self.stderr.recv_timeout(Duration::from_secs(2)) {
            stderr.push_str(&line);
            stderr.push('\n');
        }
        Ok((status.code(), stdout, stderr))
    }
}

/// The command one live census case runs, the state root its records
/// land under, and the served page the run navigates to — the caller
/// keeps the page for the run's life.
fn live_command(
    binary: &str,
    light: &str,
    dir: &Path,
    case: &Case,
    fixtures: &Path,
) -> Result<(Command, PathBuf, Page), String> {
    let state = dir.join("state");
    fs::create_dir_all(&state).map_err(|e| format!("{}: {e}", state.display()))?;
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    let canonical = fixtures
        .canonicalize()
        .map_err(|e| format!("{}: {e}", fixtures.display()))?;
    let repo = canonical
        .ancestors()
        .nth(3)
        .ok_or("the fixtures path names no repo root")?
        .to_path_buf();
    let page = Page::serve(&fixtures.join(&case.page))?;
    // Text: its stderr carries the lease events live, where the ndjson
    // encoding buffers stdout until the run ends.
    let mut command = Command::new(binary);
    command.arg("run").arg("--format").arg("text");
    for arg in &case.args {
        command.arg(arg);
    }
    command.arg("--root").arg(&repo);
    if !case.class && !light.is_empty() {
        command.arg("--light-binary").arg(light);
    }
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state)
        .env("WEBPROBE_BROWSERS_HOME", browsers_home()?);
    for (name, value) in &case.envs {
        command.env(name, value);
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    Ok((command, state, page))
}

/// One census case's document, its `{{CLASS}}` and the served page's
/// `{{BASE}}` rewritten.
fn live_doc(fixtures: &Path, case: &Case, base: &str) -> Result<String, String> {
    let class = if case.class { "full" } else { "light" };
    let doc = fs::read_to_string(fixtures.join(format!("exec-{}.kdl", case.doc)))
        .map_err(|e| format!("the exec document: {e}"))?;

    Ok(doc.replace("{{CLASS}}", class).replace("{{BASE}}", base))
}

/// Spawn one live run and feed it its document.
fn spawn_live(mut command: Command, doc: &str) -> Result<LiveRun, String> {
    let mut child = command.spawn().map_err(|e| format!("the run: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("the child's stdin is not piped")?;
    let text = doc.to_owned();
    // The feed thread ends once the child has taken the document; the
    // case never waits on it, and the pipe's close ends it either way.
    thread::spawn(move || {
        let _ = stdin.write_all(text.as_bytes());
    });
    live_of(child)
}

/// A started child's output, read as it comes; its stdin is the
/// caller's.
fn live_of(mut child: std::process::Child) -> Result<LiveRun, String> {
    let (out_send, out_recv) = std::sync::mpsc::channel::<String>();
    let (err_send, err_recv) = std::sync::mpsc::channel::<String>();
    let stdout = child
        .stdout
        .take()
        .ok_or("the child's stdout is not piped")?;
    let stderr = child
        .stderr
        .take()
        .ok_or("the child's stderr is not piped")?;
    thread::spawn(move || {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if out_send.send(line.trim_end().to_owned()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    thread::spawn(move || {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(stderr);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if err_send.send(line.trim_end().to_owned()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    Ok(LiveRun {
        child,
        lines: out_recv,
        stderr: err_recv,
    })
}

/// One session case: feed the real binary the case's NDJSON
/// commands (`{{BASE}}`/`{{CLASS}}` rewritten), then judge the
/// exit, the wire's event order and the run tree's record.
fn session_case(
    binary: &str,
    light: &str,
    fixtures: &Path,
    dir: &Path,
    case: &Case,
    name: &str,
) -> Result<(), String> {
    if binary.is_empty() {
        return Err("pass --binary <webprobe>; the case runs the real binary".to_owned());
    }
    let state = dir.join("state");
    fs::create_dir_all(&state).map_err(|e| format!("{}: {e}", state.display()))?;
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    let canonical = fixtures
        .canonicalize()
        .map_err(|e| format!("{}: {e}", fixtures.display()))?;
    let repo = canonical
        .ancestors()
        .nth(3)
        .ok_or("the fixtures path names no repo root")?
        .to_path_buf();
    let page = served(fixtures, case)?;
    let base = page.url.trim_end_matches('/');
    let class = if case.class { "full" } else { "light" };
    let path = repo
        .join("tests/fixtures/session")
        .join(format!("{}.ndjson", case.doc));
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    // A TLS row serves one self-signed origin as `{{TLS}}`, as an exec
    // row's does.
    let tls = if case.tls {
        Some(Tls::start(dir, None)?)
    } else {
        None
    };
    let host = base
        .split_once("://")
        .map_or(base, |(_, rest)| rest)
        .split([':', '/'])
        .next()
        .unwrap_or_default();
    let text = text
        .replace("{{BASE}}", base)
        .replace("{{HOST}}", host)
        .replace("{{CLASS}}", class)
        .replace("{{TLS}}", tls.as_ref().map_or("", |tls| &tls.origin));
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    if case.overflow {
        let pad = "x".repeat(17 * 1024 * 1024);
        lines.insert(
            lines.len().saturating_sub(1),
            format!("{{\"v\":1,\"id\":\"big\",\"type\":\"run\",\"kdl\":\"{pad}\"}}"),
        );
    }
    let mut command = Command::new(binary);
    command.arg("session");
    if !case.class && !light.is_empty() {
        command.arg("--light-binary").arg(light);
    }
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state)
        .env("WEBPROBE_BROWSERS_HOME", browsers_home()?);
    for (name, value) in &case.envs {
        command.env(name, value);
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|e| format!("the session: {e}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or("the session's stdin is not piped")?;
    let mut stdout = String::new();
    let mut stderr = String::new();
    // A held stdin is kept here, open, until the session has exited.
    let mut held = None;
    if case.provide.is_empty() && case.cancel.is_empty() {
        {
            let feed = lines.clone();
            let hold = case.hold;
            let feeder = thread::spawn(move || {
                for line in feed {
                    let _ = stdin.write_all(line.as_bytes());
                    let _ = stdin.write_all(b"\n");
                }
                hold.then_some(stdin)
            });
            if case.hold {
                held = feeder
                    .join()
                    .map_err(|_| "the session's stdin feeder panicked".to_owned())?;
            }
        }
        {
            let out = child
                .stdout
                .take()
                .ok_or("the session's stdout is not piped")?;
            let err = child
                .stderr
                .take()
                .ok_or("the session's stderr is not piped")?;
            let mut out = out;
            let mut err = err;
            out.read_to_string(&mut stdout)
                .map_err(|e| format!("the session's stdout: {e}"))?;
            err.read_to_string(&mut stderr)
                .map_err(|e| format!("the session's stderr: {e}"))?;
        }
    } else {
        // A client that reacts mid-stream: the input feeds up front
        // (commands queue), and a reader thread answers each
        // `provider_call` with the case's value, and cancels the
        // command the row names once the wire accepts it.
        let shared = std::sync::Arc::new(std::sync::Mutex::new(stdin));
        {
            let feed = lines.clone();
            let writer = std::sync::Arc::clone(&shared);
            thread::spawn(move || {
                let mut writer = writer.lock().unwrap();
                for line in feed {
                    let _ = writer.write_all(line.as_bytes());
                    let _ = writer.write_all(b"\n");
                }
            });
        }
        let out = child
            .stdout
            .take()
            .ok_or("the session's stdout is not piped")?;
        let answer = case.provide.clone();
        let cancel_target = case.cancel.clone();
        let cancel_event = if case.cancel_on.is_empty() {
            "accepted".to_owned()
        } else {
            case.cancel_on.clone()
        };
        let cancel_delay = if case.cancel_on.is_empty() { 500 } else { 0 };
        let writer = std::sync::Arc::clone(&shared);
        let read = thread::spawn(move || {
            let mut text = String::new();
            let mut reader = std::io::BufReader::new(out);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if !answer.is_empty()
                            && line.contains("\"type\":\"provider_call\"")
                            && let Ok(value) = serde_json::from_str::<Value>(line.trim())
                            && let Some(call) = value.get("call").and_then(Value::as_str)
                        {
                            let provide = format!(
                                "{{\"v\":1,\"type\":\"provide\",\"call\":\"{call}\",\
                                 \"ok\":true,\"value\":{answer}}}\n"
                            );
                            if let Ok(mut writer) = writer.lock() {
                                let _ = writer.write_all(provide.as_bytes());
                            }
                        }
                        if !cancel_target.is_empty()
                            && line.contains(&format!("\"type\":\"{cancel_event}\""))
                            && let Ok(value) = serde_json::from_str::<Value>(line.trim())
                            && value.get("id").and_then(Value::as_str)
                                == Some(cancel_target.as_str())
                        {
                            // Without `cancel_on`, the delay puts the
                            // cancel past the command's start, into
                            // its long wait. With it, the named event
                            // (a `provider_call`) is proof the wait
                            // began, so no delay is needed.
                            thread::sleep(Duration::from_millis(cancel_delay));
                            let cancel = format!(
                                "{{\"v\":1,\"id\":\"{cancel_target}-cancel\",\
                                 \"type\":\"cancel\",\"target\":\"{cancel_target}\"}}\n"
                            );
                            if let Ok(mut writer) = writer.lock() {
                                let _ = writer.write_all(cancel.as_bytes());
                            }
                        }
                        text.push_str(&line);
                    }
                    Err(_) => break,
                }
            }
            text
        });
        {
            let err = child
                .stderr
                .take()
                .ok_or("the session's stderr is not piped")?;
            let mut err = err;
            err.read_to_string(&mut stderr)
                .map_err(|e| format!("the session's stderr: {e}"))?;
        }
        stdout = read
            .join()
            .map_err(|_| "the session's stdout reader panicked".to_string())?;
    }
    let status = child
        .wait()
        .map_err(|e| format!("the session's exit: {e}"))?;
    drop(held);
    let exit = status.code();
    let want = case.exit.unwrap_or(0);
    if exit != Some(want) {
        return Err(format!(
            "exit {exit:?}, want {want}; stderr {stderr:?}, stdout tail {:?}",
            stdout.lines().last()
        ));
    }
    // Every event line is one JSON object; the stream's types and the
    // results' statuses are judged in order.
    let mut events: Vec<String> = Vec::new();
    let mut statuses: Vec<String> = Vec::new();
    let mut durations: Vec<Option<i64>> = Vec::new();
    let mut summary_exit: Option<i64> = None;
    let mut step_nodes: Vec<String> = Vec::new();
    let mut ready_meters: Option<Value> = None;
    let mut result_meters: Vec<Value> = Vec::new();
    let mut summary_meters: Option<Value> = None;
    let mut result_keys: Vec<Value> = Vec::new();
    let mut grant_id: Option<String> = None;
    // Every line the live session wrote meets the published wire
    // contract, `#/$defs/out`.
    let contracts = jsonschema::Registry::load(&repo.join("contracts"))?;
    // A line whose type the schema does not name is a later build's
    // event, which a reader skips: it is not validated.
    let known = contracts.pinned_types(SESSION_SCHEMA, "/$defs/out")?;
    // A failure names the line by number, type and seq, and the
    // refusal by instance path and keyword, never by a value: the line
    // may hold what a host bound as a secret.
    for (index, line) in stdout.lines().enumerate() {
        let number = index + 1;
        let value: Value = serde_json::from_str(line)
            .map_err(|e| format!("wire line {number} is not JSON: {e}"))?;
        let unnamed = value
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|kind| !known.iter().any(|known| known == kind));
        if !unnamed {
            contracts
            .validate(SESSION_SCHEMA, "/$defs/out", &value)
            .map_err(|why| {
                let kind = value
                    .get("type")
                    .map_or("absent".to_owned(), Value::to_string);
                let seq = value
                    .get("seq")
                    .map_or("absent".to_owned(), Value::to_string);
                format!(
                    "wire line {number} (type {kind}, seq {seq}) breaks the session contract at {}",
                    why.brief()
                )
            })?;
        }
        match value.get("type").and_then(Value::as_str) {
            Some("ready") => {
                ready_meters = value.get("meters").cloned();
                grant_id = value
                    .pointer("/grant/id")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
            Some("result") => {
                result_meters.extend(value.get("meters").cloned());
                result_keys.push(value.get("cache_key").cloned().unwrap_or(Value::Null));
            }
            Some("summary") => summary_meters = value.get("meters").cloned(),
            _ => {}
        }
        let kind = value
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("the wire line {line:?} names no type"))?
            .to_owned();
        if kind == "result"
            && let Some(status) = value.get("status").and_then(Value::as_str)
        {
            statuses.push(status.to_owned());
            durations.push(value.get("duration_ms").and_then(Value::as_i64));
        }
        if kind == "summary" {
            summary_exit = value.get("exit_code").and_then(Value::as_i64);
        }
        if kind == "step" {
            step_nodes.push(
                value
                    .get("node")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            );
        }
        events.push(kind);
    }
    if events.first().map(String::as_str) != Some("hello") {
        return Err(format!(
            "the first event is {:?}, not hello",
            events.first()
        ));
    }
    // The named events appear, in order, among the stream's own order.
    let mut at = 0;
    for wanted in &case.events {
        let found = events[at..]
            .iter()
            .position(|kind| kind == wanted)
            .map(|found| found + at)
            .ok_or_else(|| format!("no {wanted} event follows position {at}: {events:?}"))?;
        at = found + 1;
    }
    if statuses != case.statuses {
        return Err(format!(
            "result statuses {statuses:?}, want {:?}",
            case.statuses
        ));
    }
    if let Some(want) = &case.step_nodes
        && &step_nodes != want
    {
        return Err(format!("step events {step_nodes:?}, want {want:?}"));
    }
    stdout_tokens(case, &stdout)?;
    // What the launch could not vouch for is in the session's summary as
    // in a run's: root starts the full class without its sandbox.
    // SAFETY: geteuid only reads.
    if case.class && grant_id.is_some() && unsafe { libc::geteuid() } == 0 {
        let declared = stdout
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|line| line.get("type").and_then(Value::as_str) == Some("summary"))
            .all(|line| {
                line.get("limits")
                    .is_some_and(|limits| limits.to_string().contains("sandbox-disabled-at-root"))
            });
        if !declared {
            return Err("the summary's limits leave out the disabled sandbox".to_owned());
        }
    }
    if let Some(mode @ ("partition" | "reset")) = case.meters.as_deref() {
        // The session's own `run.json` carries the whole, not null.
        let runs = state.join("webprobe").join("runs");
        let mut whole: Option<Value> = None;
        for entry in fs::read_dir(&runs).map_err(|e| format!("{}: {e}", runs.display()))? {
            let path = entry.map_err(|e| e.to_string())?.path().join("run.json");
            if let Ok(bytes) = fs::read(&path) {
                let record: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                if record.get("verb").and_then(Value::as_str) == Some("session") {
                    whole = record.get("meters").cloned();
                }
            }
        }
        if whole.as_ref() != summary_meters.as_ref() || summary_meters.is_none() {
            return Err(format!(
                "session run.json meters {whole:?} differ from the summary's {summary_meters:?}"
            ));
        }
        check_partition(
            ready_meters.as_ref(),
            &result_meters,
            summary_meters.as_ref(),
            statuses.len(),
        )?;
        // The first command starts from clean state: a managed browser
        // gives its `run` a key; the later `run` and the `vars` none. A
        // successful `reset` makes the state clean again, so the `run`
        // after it is keyed too, and the reset itself is not.
        let keyed: Vec<bool> = result_keys.iter().map(Value::is_string).collect();
        let want: &[bool] = if mode == "reset" {
            &[true, false, true, false]
        } else {
            &[true, false, false]
        };
        if keyed != want {
            return Err(format!(
                "result cache_keys {result_keys:?}, want keyed {want:?}"
            ));
        }
    }
    // The interrupted result answered within the bound the row names:
    // promptness against the cancelled wait's own, much longer timeout.
    if let Some(bound) = case.prompt_ms {
        let took = statuses
            .iter()
            .zip(&durations)
            .find(|(status, _)| status.as_str() == "interrupted")
            .and_then(|(_, ms)| *ms);
        match took {
            Some(ms) if ms <= bound as i64 => {}
            other => {
                return Err(format!(
                    "the interrupted result took {other:?} ms, past prompt_ms={bound}"
                ));
            }
        }
    }
    // A named cause code rides the wire: the interrupted command's
    // precedence reason or the summary's, both on stdout.
    for code in &case.codes {
        if !stdout.contains(code.as_str()) && !stderr.contains(code.as_str()) {
            return Err(format!(
                "neither stream names {code:?}; stdout tail {:?}, stderr {:?}",
                stdout.lines().last(),
                stderr.lines().next()
            ));
        }
    }
    // A secret the case binds must reach neither stream nor any file
    // the session wrote.
    for value in &case.secret {
        check_secret(value, stdout.as_bytes(), &stderr, &state)
            .map_err(|why| format!("the secret {value:?}: {why}"))?;
    }
    // The session's grant is gone once it has exited: `webprobe status`
    // over the same ledger no longer lists it.
    if case.status_after {
        let grant = grant_id.ok_or("ready named no grant id")?;
        let output = Command::new(binary)
            .args(["status", "--format", "json"])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .output()
            .map_err(|e| format!("webprobe status: {e}"))?;
        let report: Value = serde_json::from_slice(&output.stdout)
            .map_err(|e| format!("webprobe status is not JSON: {e}"))?;
        let grants = report
            .pointer("/verdict/grants")
            .and_then(Value::as_array)
            .ok_or("webprobe status lists no grants array")?;
        if grants
            .iter()
            .any(|entry| entry.to_string().contains(&grant))
        {
            return Err(format!("webprobe status still lists the grant {grant}"));
        }
    }
    // A callback-served provider names its transport in the step
    // record, so the wire shows which channel answered.
    if !case.provide.is_empty() && !stdout.contains("\"provider_via\":\"callback\"") {
        return Err("no step record carries provider_via=callback".to_owned());
    }
    // The wire's summary exit agrees with the process exit, and the
    // run tree's record carries the same code: no summary may claim an
    // exit the process did not return.
    if let Some(summary) = summary_exit {
        if summary != i64::from(want) {
            return Err(format!(
                "the summary names exit {summary}, the process exited {want}"
            ));
        }
    }
    if !case.skip_record {
        let runs = state.join("webprobe").join("runs");
        let record = run_record(&runs)?;
        if record.get("exit_code") != Some(&json!(want)) {
            return Err(format!(
                "run.json exit_code {:?} is not {want}",
                record.get("exit_code")
            ));
        }
        if !case.run_json.is_empty() && !record.to_string().contains(&case.run_json) {
            return Err(format!("run.json lacks {:?}: {record}", case.run_json));
        }
        for value in &case.tree_secret {
            check_secret(value, &[], "", &runs)?;
        }
        // A session's step records live in its events stream, always
        // at trace level, whatever the wire's init level admitted.
        if let Some(counts) = &case.audits {
            let stream = run_text(&runs, "events.ndjson")?;
            let steps = stream
                .lines()
                .map(serde_json::from_str)
                .collect::<Result<Vec<Value>, _>>()
                .map_err(|e| format!("events.ndjson: {e}"))?;
            check_audits(&runs, &Value::Array(steps), counts)?;
        }
    }
    drop(page);
    println!(
        "  {name}: session exit {want} over {} wire events",
        events.len()
    );
    Ok(())
}

/// Every descendant pid of `pid`, breadth-first through every task's
/// `children` file.
fn descendants(pid: u32) -> Vec<u32> {
    let mut found = Vec::new();
    let mut frontier = vec![pid];
    while let Some(one) = frontier.pop() {
        let tasks = format!("/proc/{one}/task");
        let Ok(entries) = fs::read_dir(&tasks) else {
            continue;
        };
        for task in entries.flatten() {
            let Ok(text) = fs::read_to_string(task.path().join("children")) else {
                continue;
            };
            for word in text.split_whitespace() {
                if let Ok(child) = word.parse::<u32>()
                    && !found.contains(&child)
                {
                    found.push(child);
                    frontier.push(child);
                }
            }
        }
    }
    found
}

/// A signal mid-drive, after a step record proves the run is executing:
/// the run ends 130 (INT) or 143 (TERM) with its grant released, the
/// scope gone and the browser dead.
fn exec_signal(
    binary: &str,
    light: &str,
    fixtures: &Path,
    dir: &Path,
    case: &Case,
    name: &str,
) -> Result<(), String> {
    if binary.is_empty() {
        return Err("pass --binary <webprobe>; the case runs the real binary".to_owned());
    }
    let which = match case.signal.as_str() {
        "INT" => (libc::SIGINT, 130, "sigint"),
        "TERM" => (libc::SIGTERM, 143, "sigterm"),
        other => return Err(format!("signal={other} is not INT or TERM")),
    };
    let (command, state, page) = live_command(binary, light, dir, case, fixtures)?;
    let base = page.url.trim_end_matches('/').to_owned();
    let doc = live_doc(fixtures, case, &base)?;
    let live = spawn_live(command, &doc)?;
    // The grant line is the live marker; the document's waits then hold
    // the run mid-drive for well longer than this delay.
    live.until_granted()?;
    thread::sleep(Duration::from_secs(6));
    let pid = live.child.id();
    signal(pid, which.0).map_err(|e| format!("signal {}: {e}", which.2))?;
    let (exit, stdout, stderr) = live.finish()?;
    drop(page);
    match exit {
        Some(code) if code == which.1 => {}
        other => {
            return Err(format!(
                "exit {other:?}, want {}; stderr {stderr:?}, stdout {stdout:?}",
                which.1
            ));
        }
    }
    // The interrupted verdict's record names the code; the streams say
    // the signal in prose.
    if !stderr.contains(which.2.to_uppercase().as_str())
        && !stdout.contains(which.2.to_uppercase().as_str())
    {
        return Err(format!("neither stream names the signal: {stderr:?}"));
    }
    // What the run did before the signal is said and recorded.
    stdout_tokens(case, &stdout)?;
    let record = run_record(&state.join("webprobe").join("runs"))?;
    let kept = run_text(&state.join("webprobe").join("runs"), "events.ndjson")?;
    let result = run_text(&state.join("webprobe").join("runs"), "result.json")?;
    for secret in &case.secret {
        if [&stdout, &stderr, &kept, &result]
            .iter()
            .any(|text| text.contains(secret.as_str()))
        {
            return Err(format!("the interrupted run shows {secret:?}: {stdout}"));
        }
    }
    if !kept.contains("\"type\":\"step\"") {
        return Err(format!("events.ndjson holds no finished step: {kept}"));
    }
    if record.get("exit_code") != Some(&json!(which.1)) {
        return Err(format!(
            "run.json exit_code {:?} is not {}",
            record.get("exit_code"),
            which.1
        ));
    }
    // As the vet interrupt cases witness, the interrupted record names
    // the signal in its reason.
    let record_path = {
        let mut found = Vec::new();
        fn walk(dir: &Path, found: &mut Vec<PathBuf>) {
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, found);
                } else if path.file_name().is_some_and(|n| n == "run.json") {
                    found.push(path);
                }
            }
        }
        walk(&state.join("webprobe").join("runs"), &mut found);
        found
    };
    let spelled = format!("interrupted by {}", which.2.to_uppercase());
    let said = record_path.iter().any(|path| {
        fs::read_to_string(path)
            .map(|text| text.contains(&spelled))
            .unwrap_or(false)
    });
    if !said {
        return Err(format!("run.json does not say {spelled:?}"));
    }
    released_clean(&record, light, case)?;
    println!(
        "  {name}: exit {} mid-drive with the grant released",
        which.1
    );
    Ok(())
}

/// One diff case: two real runs against one served page — one passing,
/// one failing on the same step paths — then the binary's diff verb
/// over both, the identical pair, an absent operand and the one-operand
/// usage error.
fn diff_case(
    binary: &str,
    light: &str,
    fixtures: &Path,
    dir: &Path,
    case: &Case,
    name: &str,
) -> Result<(), String> {
    if binary.is_empty() {
        return Err("pass --binary <webprobe>; the case runs the real binary".to_owned());
    }
    let class = if case.class { "full" } else { "light" };
    let page = Page::serve(&fixtures.join(&case.page))?;
    let base = page.url.trim_end_matches('/').to_owned();
    let state = dir.join("state");
    fs::create_dir_all(&state).map_err(|e| format!("{}: {e}", state.display()))?;
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    let canonical = fixtures
        .canonicalize()
        .map_err(|e| format!("{}: {e}", fixtures.display()))?;
    let repo = canonical
        .ancestors()
        .nth(3)
        .ok_or("the fixtures path names no repo root")?
        .to_path_buf();
    let doc_of = |which: &str| -> Result<String, String> {
        let doc = fs::read_to_string(fixtures.join(format!("exec-diff-{which}.kdl")))
            .map_err(|e| format!("the {which} document: {e}"))?;
        Ok(doc.replace("{{CLASS}}", class).replace("{{BASE}}", &base))
    };
    let invoke = |doc: &str| -> Result<(std::process::Output, String), String> {
        let mut command = Command::new(binary);
        command
            .arg("run")
            .arg("--root")
            .arg(&repo)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &home)
            .env("XDG_STATE_HOME", &state)
            .env("WEBPROBE_BROWSERS_HOME", browsers_home()?);
        if !case.class && !light.is_empty() {
            command.arg("--light-binary").arg(light);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|e| format!("{binary}: {e}"))?;
        let mut stdin = child.stdin.take().ok_or("the child's stdin is not piped")?;
        let text = doc.to_owned();
        let fed = std::thread::spawn(move || stdin.write_all(text.as_bytes()).map(|_| ()));
        let output = child
            .wait_with_output()
            .map_err(|e| format!("{binary}: {e}"))?;
        let _ = fed.join();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        Ok((output, stderr))
    };
    let (pass, stderr) = invoke(&doc_of("pass")?)?;
    match pass.status.code() {
        Some(0) => {}
        other => return Err(format!("the passing run exited {other:?}: {stderr}")),
    }
    let (fail, stderr) = invoke(&doc_of("fail")?)?;
    match fail.status.code() {
        Some(1) => {}
        other => return Err(format!("the failing run exited {other:?}: {stderr}")),
    }
    drop(page);
    // The two run trees, told apart by the exit their records name.
    let runs = state.join("webprobe").join("runs");
    let trees: Vec<PathBuf> = fs::read_dir(&runs)
        .map_err(|e| format!("{}: {e}", runs.display()))?
        .flatten()
        .map(|entry| entry.path())
        .collect();
    let exit_of = |tree: &Path| -> Result<i64, String> {
        let text = fs::read_to_string(tree.join("run.json"))
            .map_err(|e| format!("{}: {e}", tree.join("run.json").display()))?;
        let value: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        value
            .get("exit_code")
            .and_then(Value::as_i64)
            .ok_or_else(|| format!("{} names no exit_code", tree.display()))
    };
    let a = trees
        .iter()
        .find(|tree| exit_of(tree) == Ok(0))
        .ok_or("no passing run tree under the state home")?
        .clone();
    let b = trees
        .iter()
        .find(|tree| exit_of(tree) == Ok(1))
        .ok_or("no failing run tree under the state home")?
        .clone();
    let diff = |args: &[&str]| -> Result<(std::process::Output, String, String), String> {
        let mut command = Command::new(binary);
        command
            .arg("diff")
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin");
        let output = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("{binary} diff: {e}"))?;
        Ok((
            output.clone(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    };
    let a_s = a.to_string_lossy().into_owned();
    let b_s = b.to_string_lossy().into_owned();
    let (out, stdout, stderr) = diff(&[&a_s, &b_s])?;
    match out.status.code() {
        Some(1) => {}
        other => {
            return Err(format!(
                "the changed diff exited {other:?}; stdout {stdout:?}, stderr {stderr:?}"
            ));
        }
    }
    if stdout.contains("kept.txt") {
        return Err(format!(
            "the same file kept in each run's own directory reads as a difference: {stdout:?}"
        ));
    }
    if !stdout.contains("change page/") || !stdout.contains("→ FAIL") {
        return Err(format!(
            "the changed diff lacks its verdict-change line: {stdout:?}"
        ));
    }
    if !stdout.contains("exit 0 pass → 1 fail") {
        return Err(format!("the changed diff lacks its exit delta: {stdout:?}"));
    }
    let (out, stdout, stderr) = diff(&[&a_s, &a_s])?;
    match out.status.code() {
        Some(0) => {}
        other => {
            return Err(format!(
                "the identical diff exited {other:?}; stdout {stdout:?}, stderr {stderr:?}"
            ));
        }
    }
    if !stdout.contains("no differences") {
        return Err(format!(
            "the identical diff reports differences: {stdout:?}"
        ));
    }
    let absent = runs.join("no-such-run");
    let absent_s = absent.to_string_lossy().into_owned();
    let (out, _stdout, _stderr) = diff(&[&a_s, &absent_s])?;
    match out.status.code() {
        Some(2) => {}
        other => return Err(format!("the absent-operand diff exited {other:?}")),
    }
    let (out, _stdout, _stderr) = diff(&[&a_s])?;
    match out.status.code() {
        Some(6) => {}
        other => return Err(format!("the one-operand diff exited {other:?}")),
    }
    println!("  {name}: two captured runs diffed; changed 1, identical 0, absent 2, usage 6");
    Ok(())
}

/// The browser killed mid-drive: the next browser-touching step learns
/// the crash by name and the run ends through the infra row 4.
fn exec_crash(
    binary: &str,
    light: &str,
    fixtures: &Path,
    dir: &Path,
    case: &Case,
    name: &str,
) -> Result<(), String> {
    if binary.is_empty() {
        return Err("pass --binary <webprobe>; the case runs the real binary".to_owned());
    }
    let (command, state, page) = live_command(binary, light, dir, case, fixtures)?;
    let base = page.url.trim_end_matches('/').to_owned();
    let doc = live_doc(fixtures, case, &base)?;
    let live = spawn_live(command, &doc)?;
    // The browser is up and the run driving once the grant stands; the
    // document then waits well past this delay.
    live.until_granted()?;
    thread::sleep(Duration::from_secs(4));
    let pid = live.child.id();
    let killed = descendants(pid);
    if killed.is_empty() {
        return Err("the run had no browser to kill".to_owned());
    }
    for victim in &killed {
        let _ = signal(*victim, libc::SIGKILL);
    }
    let (exit, stdout, stderr) = live.finish()?;
    drop(page);
    match exit {
        Some(4) => {}
        other => {
            return Err(format!(
                "exit {other:?}, want 4; stderr {stderr:?}, stdout {stdout:?}"
            ));
        }
    }
    if !stderr.contains("backend-crashed") && !stdout.contains("backend-crashed") {
        return Err(format!("neither stream names backend-crashed: {stderr:?}"));
    }
    let runs = state.join("webprobe").join("runs");
    let record = run_record(&runs)?;
    if record.get("exit_code") != Some(&json!(4)) {
        return Err(format!(
            "run.json exit_code {:?} is not 4",
            record.get("exit_code")
        ));
    }
    // The dead browser's last words survive it: the landed log, and
    // the crash's reason quoting its tail, on stderr and in the record.
    if case.browser_log {
        check_browser_log(&runs, &record, &case.browser_log_has)?;
        let quoted = "the browser's last output (logs/browser.log): ";
        let verdict = record["verdict"].as_str().unwrap_or_default();
        if !stderr.contains(quoted) || !verdict.contains(quoted) {
            return Err(format!(
                "the crash's reason quotes no browser output: stderr {stderr:?}, run.json \
                 verdict {verdict:?}"
            ));
        }
        println!("  {name}: verdict {verdict:?}");
    }
    for secret in &case.secret {
        check_secret(secret, stdout.as_bytes(), &stderr, &runs)?;
    }
    released_clean(&record, light, case)?;
    println!(
        "  {name}: browser killed mid-drive, {} descendant(s), exit 4 by name",
        killed.len()
    );
    Ok(())
}

/// A queue that cannot grant: a blocker holds the budget less 32 MiB in
/// the run's own ledger, and the bounded wait ends `lease-timeout`.
fn exec_lease_timeout(
    binary: &str,
    light: &str,
    fixtures: &Path,
    dir: &Path,
    case: &Case,
    name: &str,
) -> Result<(), String> {
    if binary.is_empty() {
        return Err("pass --binary <webprobe>; the case runs the real binary".to_owned());
    }
    let (mut command, _state, page) = live_command(binary, light, dir, case, fixtures)?;
    let base = page.url.trim_end_matches('/').to_owned();
    let doc = live_doc(fixtures, case, &base)?;
    let ledger = dir.join("ledger");
    let located: &'static webprobe_lease::Ledger = Box::leak(Box::new(
        locate_with(
            &Candidates::with_override(ledger.to_string_lossy().into_owned()),
            &StatfsProbe,
        )
        .map_err(|e| e.to_string())?,
    ));
    let source = Source::host();
    let budget = located
        .fence_probed("drive-budget", &source, |_, probe| {
            Ok(probe.admission.budget)
        })
        .map_err(|e| format!("the budget probe: {e}"))?;
    let parent = located.parent_slice(&source).map_err(|e| e.to_string())?;
    let mib = (budget.memory_bytes >> 20).saturating_sub(32);
    let request = webprobe_lease::Request::new(mib, Class::Full.default_millicores())
        .ok_or("the blocker reservation is not representable")?;
    let id = located.mint().map_err(|e| e.to_string())?;
    let req = LeaseRequest::new(
        id,
        Class::Full,
        request,
        "drive-blocker",
        dir.join("blocker").to_string_lossy().into_owned(),
    )
    .with_wait_timeout_ms(10_000);
    let probes = Probes::new(source, parent.cpu_stat());
    let at = now_ms().map_err(|e| e.to_string())?;
    let out = match located.request(req, probes, at, &mut |_| {}) {
        Outcome::Queued(ticket) => ticket.wait(&mut |_| {}),
        other => other,
    };
    let blocker = match out {
        Outcome::Granted(grant) => grant,
        other => return Err(format!("the blocker ended {}", other.kind())),
    };
    command.env("WEBPROBE_LEDGER", &ledger);
    let live = spawn_live(command, &doc)?;
    let (exit, stdout, stderr) = live.finish()?;
    drop(page);
    blocker
        .release(&mut |_| {})
        .map_err(|e| format!("the blocker release: {e}"))?;
    match exit {
        Some(4) => {}
        other => {
            return Err(format!(
                "exit {other:?}, want 4; stderr {stderr:?}, stdout {stdout:?}"
            ));
        }
    }
    if !stderr.contains("lease-timeout") && !stdout.contains("lease-timeout") {
        return Err(format!("neither stream names lease-timeout: {stderr:?}"));
    }
    println!("  {name}: the bounded wait ended lease-timeout, exit 4");
    Ok(())
}

/// A finished census run leaves nothing behind: its grant scope is gone
/// and no browser of its class survives.
fn released_clean(record: &Value, light: &str, case: &Case) -> Result<(), String> {
    let cgroup = record
        .get("grant")
        .and_then(|grant| grant.get("cgroup_path"))
        .and_then(Value::as_str)
        .ok_or("run.json names no grant cgroup")?;
    if Path::new(cgroup).exists() {
        return Err(format!("scope {cgroup} outlived the run"));
    }
    let pattern = if case.class {
        let (binary, _) = managed("chromium")?;
        binary.display().to_string()
    } else if light.is_empty() {
        let (binary, _) = managed("lightpanda")?;
        format!("{} serve", binary.display())
    } else {
        format!("{light} serve")
    };
    no_processes(&pattern)
}

/// The AX-tree enablement cost on chromium: enable the Accessibility
/// domain on one loaded page, take its full AX tree, and record the
/// latency of both and the scope's memory before, after and at peak.
/// The numbers are the recorded evidence; the case fails only when the
/// tree cannot be taken or the scope cannot be read.
fn ax_cost(fixtures: &Path, dir: &Path, name: &str) -> Result<(), String> {
    let (grant, scope) = granted(dir, Class::Full)?;
    let home = home(dir)?;
    let page = Page::serve(&fixtures.join("exec.html"))?;
    let driven = (|| -> Result<(), String> {
        let (binary, version) = managed("chromium")?;
        let browser = Browser {
            binary,
            class: Class::Full,
            version: Some(version),
        };
        let who = identity(&grant, &browser)?;
        let mut driver = webprobe_driver::launch::start(
            &grant,
            &launch_cfg(&browser, &home, &home.join("profile")),
        )
        .and_then(|spawned| spawned.connect(who))
        .map_err(|e| e.to_string())?;
        let session = driver
            .attach("about:blank", None)
            .map_err(|e| e.to_string())?;
        load(&session, &page.url)?;
        // A cgroup v1 memory controller spells the same two reads
        // `memory.usage_in_bytes` and `memory.max_usage_in_bytes`.
        let memory = |word: &str| -> Result<u64, String> {
            let legacy = match word {
                "memory.current" => "memory.usage_in_bytes",
                _ => "memory.max_usage_in_bytes",
            };
            let text = fs::read_to_string(scope.join(word))
                .or_else(|_| fs::read_to_string(scope.join(legacy)))
                .map_err(|e| format!("{word} (or {legacy}): {e}"))?;
            text.trim()
                .parse::<u64>()
                .map_err(|e| format!("{word}: {e}"))
        };
        let before = memory("memory.current")?;
        let enable_started = Instant::now();
        session
            .call("Accessibility.enable", json!({}))
            .map_err(|e| format!("Accessibility.enable: {e}"))?;
        let enable_ms = u64::try_from(enable_started.elapsed().as_micros())
            .unwrap_or(u64::MAX)
            .div_ceil(1000)
            .max(1);
        let tree_started = Instant::now();
        let tree = session
            .call("Accessibility.getFullAXTree", json!({}))
            .map_err(|e| format!("Accessibility.getFullAXTree: {e}"))?;
        let tree_ms = u64::try_from(tree_started.elapsed().as_micros())
            .unwrap_or(u64::MAX)
            .div_ceil(1000)
            .max(1);
        let nodes = tree
            .get("nodes")
            .and_then(|nodes| nodes.as_array())
            .map_or(0, |n| n.len());
        if nodes == 0 {
            return Err("the full AX tree answered no nodes".to_owned());
        }
        let after = memory("memory.current")?;
        let peak = memory("memory.peak")?;
        println!(
            "  {name}: enable {enable_ms} ms, full tree {nodes} nodes in {tree_ms} ms; \
             scope memory before {} MiB, after {} MiB, peak {} MiB",
            before / (1 << 20),
            after / (1 << 20),
            peak / (1 << 20),
        );
        driver.close_target(&session).map_err(|e| e.to_string())?;
        let _ = driver.close();
        Ok(())
    })();
    drop(page);
    let release = grant.release(&mut |_| {});
    driven?;
    release.map_err(|e| format!("the release: {e}"))?;
    if scope.exists() {
        return Err(format!("scope {} outlived the release", scope.display()));
    }
    let (binary, _) = managed("chromium")?;
    no_processes(&binary.display().to_string())
}

fn set_executable(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).map_err(|e| format!("{}: {e}", path.display()))
}

/// Send `signal` to `pid`.
fn signal(pid: u32, signal: i32) -> Result<(), String> {
    let pid = libc::pid_t::try_from(pid).map_err(|_| format!("pid {pid}"))?;
    // SAFETY: kill only reads its arguments.
    if unsafe { libc::kill(pid, signal) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

/// The `/etc` audit around an mTLS case's judged run: the pinned
/// listing must be byte-identical, the host's pinned policy file
/// keeps its checksum, and neither policy path keeps a mount.
struct EtcAudit {
    before: Vec<u8>,
    devbox: Option<(PathBuf, String)>,
}

/// The two read paths a policy run could ever bind over.
const POLICY_PATHS: &[&str] = &[
    "/etc/opt/chrome/policies/managed",
    "/etc/opt/chrome_for_testing/policies/managed",
];

impl EtcAudit {
    fn before() -> Result<Self, String> {
        let devbox = PathBuf::from("/etc/devbox-e2e.json");
        let devbox = if devbox.is_file() {
            let sum = Command::new("/usr/bin/sha256sum")
                .arg(&devbox)
                .output()
                .map_err(|e| format!("sha256sum: {e}"))?;
            if !sum.status.success() {
                return Err("sha256sum of /etc/devbox-e2e.json failed".to_owned());
            }
            Some((devbox, String::from_utf8_lossy(&sum.stdout).into_owned()))
        } else {
            None
        };
        Ok(Self {
            before: find_etc()?,
            devbox,
        })
    }

    fn after(self) -> Result<(), String> {
        let after = find_etc()?;
        if after != self.before {
            return Err("/etc changed across the run: the pinned listing differs".to_owned());
        }
        if let Some((path, was)) = &self.devbox {
            let check = Command::new("/usr/bin/sha256sum")
                .arg("-c")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .map_err(|e| format!("sha256sum -c: {e}"))?;
            check
                .stdin
                .as_ref()
                .ok_or("sha256sum -c has no stdin")?
                .write_all(was.as_bytes())
                .map_err(|e| format!("sha256sum -c: {e}"))?;
            let done = check
                .wait_with_output()
                .map_err(|e| format!("sha256sum -c: {e}"))?;
            if !done.status.success() {
                return Err(format!("{} changed across the run", path.display()));
            }
        }
        for path in POLICY_PATHS {
            let found = Command::new("/usr/bin/findmnt")
                .arg(path)
                .status()
                .map_err(|e| format!("findmnt {path}: {e}"))?;
            if found.code() != Some(1) {
                return Err(format!(
                    "findmnt {path} exited {:?}, not 1: a mount may be left",
                    found.code()
                ));
            }
        }
        Ok(())
    }
}

/// `/etc` as a pinned listing: `/usr/bin/find` only, because the PATH
/// shim's listing is not evidence.
fn find_etc() -> Result<Vec<u8>, String> {
    let listed = Command::new("/usr/bin/find")
        .arg("/etc")
        .arg("-xdev")
        .arg("-printf")
        .arg("%p %s %T@ %m\n")
        .output()
        .map_err(|e| format!("/usr/bin/find /etc: {e}"))?;
    if !listed.status.success() {
        return Err("the pinned find of /etc failed".to_owned());
    }
    let mut lines: Vec<Vec<u8>> = listed
        .stdout
        .split(|byte| *byte == b'\n')
        .map(|line| line.to_vec())
        .collect();
    lines.sort_unstable();
    Ok(lines.join(&b'\n'))
}

/// One served update manifest and CRX: the committed extension packed
/// by the managed browser itself, its policy id derived from the
/// packing key, and a plain-http server bound to loopback for the
/// case's life.
struct ExtForce {
    id: String,
    manifest_url: String,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl ExtForce {
    fn start(dir: &Path, extension: &Path) -> Result<Self, String> {
        let (binary, _) = managed("chromium")?;
        let at = dir.join("extforce");
        fs::create_dir_all(&at).map_err(|e| format!("{}: {e}", at.display()))?;
        // Pack from a scratch copy: the CRX lands beside the directory
        // it was packed from, and the committed tree is never written.
        let source = at.join("hello");
        copy_tree(extension, &source)?;
        let extension = source.as_path();
        let key = at.join("key.pem");
        let packed = at.join("ext.crx");
        let run = |args: &[&str]| -> Result<(), String> {
            let done = Command::new("/usr/bin/openssl")
                .args(args)
                .current_dir(&at)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output()
                .map_err(|e| format!("openssl {}: {e}", args[0]))?;
            if done.status.success() {
                return Ok(());
            }
            Err(format!(
                "openssl {}: {}",
                args[0],
                String::from_utf8_lossy(&done.stderr).trim()
            ))
        };
        run(&["genrsa", "-out", key.to_string_lossy().as_ref(), "2048"])?;
        // The packer is the browser itself: the CRX it writes is the
        // CRX its updater accepts, and the key it embeds is the key the
        // id derives from.
        let packed_run = Command::new(&binary)
            .arg(format!("--pack-extension={}", extension.display()))
            .arg(format!("--pack-extension-key={}", key.display()))
            .arg("--no-sandbox")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("{}: {e}", binary.display()))?;
        if !packed_run.status.success() {
            return Err(format!(
                "packing {} failed: {}",
                extension.display(),
                String::from_utf8_lossy(&packed_run.stderr).trim()
            ));
        }
        fs::rename(extension.with_extension("crx"), &packed)
            .map_err(|e| format!("{}: {e}", packed.display()))?;
        run(&[
            "rsa",
            "-in",
            key.to_string_lossy().as_ref(),
            "-pubout",
            "-outform",
            "DER",
            "-out",
            at.join("pub.der").to_string_lossy().as_ref(),
        ])?;
        let der = fs::read(at.join("pub.der"))
            .map_err(|e| format!("{}: {e}", at.join("pub.der").display()))?;
        let digest = Sha256::digest(&der);
        let id: String = digest
            .iter()
            .take(16)
            .flat_map(|byte| [byte >> 4, byte & 0xf])
            .map(|nibble| (b'a' + nibble) as char)
            .collect();
        let listener =
            TcpListener::bind(("127.0.0.1", 0)).map_err(|e| format!("a loopback port: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("the port: {e}"))?
            .port();
        let origin = format!("http://127.0.0.1:{port}");
        let manifest = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <gupdate xmlns=\"http://www.google.com/update2/response\" protocol=\"2.0\">\n\
             \x20 <app appid=\"{id}\">\n\
             \x20   <updatecheck codebase=\"{origin}/ext.crx\" version=\"1.0\" />\n\
             \x20 </app>\n\
             </gupdate>\n"
        );
        let manifest_url = format!("{origin}/updates.xml");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flagged = std::sync::Arc::clone(&stop);
        let crx = fs::read(&packed).map_err(|e| format!("{}: {e}", packed.display()))?;
        std::thread::spawn(move || serve_updates(listener, manifest, crx, flagged));
        Ok(Self {
            id,
            manifest_url,
            stop,
        })
    }
}

impl Drop for ExtForce {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Serve the update manifest and the CRX until the case ends; each
/// response is whole and unbuffered, so the updater reads what it
/// asked for.
fn serve_updates(
    listener: TcpListener,
    manifest: String,
    crx: Vec<u8>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    let crx = std::sync::Arc::new(crx);
    loop {
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut request = [0u8; 2048];
        let read = stream.read(&mut request).unwrap_or(0);
        let text = String::from_utf8_lossy(&request[..read]).into_owned();
        let path = text
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .split('?')
            .next()
            .unwrap_or_default()
            .to_owned();
        let (kind, body) = if path.starts_with("/updates.xml") {
            ("application/xml", manifest.clone().into_bytes())
        } else if path.starts_with("/ext.crx") {
            ("application/octet-stream", (*crx).clone())
        } else {
            ("text/plain", Vec::new())
        };
        let head = format!(
            "HTTP/1.0 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(&body);
        let _ = stream.flush();
    }
}

/// Take the install's policy lock, `mtls.lock` of the managed chromium
/// the run resolves, and hold it until the returned file drops. It is
/// taken as the product takes it, an exclusive `flock` that never waits,
/// so a run that reaches its policy finds the install busy.
fn hold_policy_lock() -> Result<std::fs::File, String> {
    use std::os::fd::AsRawFd;
    let (_, version) = managed("chromium")?;
    let lock = browsers_home()?
        .join("chromium")
        .join(&version)
        .join("mtls.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock)
        .map_err(|e| format!("{}: {e}", lock.display()))?;
    // SAFETY: a valid open descriptor and a constant operation.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(format!(
            "{} is held already: {}",
            lock.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(file)
}

/// Whether a variable names a proxy or the hosts that bypass one.
fn is_proxy(name: &str) -> bool {
    ["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"]
        .iter()
        .any(|known| known.eq_ignore_ascii_case(name))
}

/// Whether a variable says how this host reaches the npm registry, the
/// set the CLI hands its own node runner.
fn reaches_registry(name: &str) -> bool {
    const NAMES: [&str; 7] = [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "ALL_PROXY",
        "NODE_EXTRA_CA_CERTS",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ];
    NAMES.iter().any(|known| known.eq_ignore_ascii_case(name))
        || name
            .get(..11)
            .is_some_and(|head| head.eq_ignore_ascii_case("npm_config_"))
}
