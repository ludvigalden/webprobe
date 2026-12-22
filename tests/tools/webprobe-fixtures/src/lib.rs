//! The vet suite runs the built `webprobe` binary black-box; the report
//! suite replays outcome scripts through the report replay tool.

mod browser;
pub mod cdpstub;
mod contract;
mod jar;
mod jsonschema;
mod lease;
mod levels;
mod manifest;
mod policy;
mod prune;
mod publication;
mod redaction;
mod report;
mod run;
mod signal;
mod wire;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::Parser;

use crate::manifest::{Case, Coverage};

#[derive(Parser)]
#[command(
    name = "webprobe-fixtures",
    about = "Run the vet, report and prune fixture suites",
    long_about = "Run the vet fixture suite against a built webprobe binary and \
        the report fixture suite against the built report replay tool, then \
        the prune and pin suite against the same webprobe binary, and the \
        session wire contract over every session fixture line.\n\n\
        Every case runs its binary once as a child process, with an empty \
        environment apart from PATH, TMPDIR, HOME, XDG_STATE_HOME and \
        WEBPROBE_LEDGER, all pointing into a per-case scratch directory \
        under the system temporary directory (plus WEBPROBE_LEVEL where a \
        case sets it; a vet case may leave WEBPROBE_LEDGER unset), \
        which is removed afterwards. No network and \
        no browser are used. One line per case goes to stdout; the run \
        exits 1 on any mismatch, on zero selected cases, on an empty report \
        set, on a refusal code without a fixture, or on a missing or \
        unclassified reachability row, on a prune refusal or tier no \
        passing case shows, and 2 when a suite cannot be read or a named \
        case is in none of them.\n\n\
        Named cases run alone: each CASE is a case name as the verdict \
        lines spell it (`run/managed-full`, `report/cells/empty-cell.outcome`) \
        or `prune`, the whole prune and pin suite, whose witnessed tiers \
        are judged only over all of its cases. The suite-wide checks that \
        read only the manifests (the census, the refusal-code coverage, \
        the reachability ledger) run whatever is selected. `--list` prints \
        every case as relmap-cases records (protocol 1), grouped as the \
        names are handed, and runs none."
)]
struct Cli {
    /// The webprobe binary to exercise
    #[arg(long, value_name = "PATH", required_unless_present = "list")]
    binary: Option<PathBuf>,
    /// The report replay tool to exercise
    #[arg(long, value_name = "PATH", required_unless_present = "list")]
    replay: Option<PathBuf>,
    /// The `kdlith` executable the publication cases run
    #[arg(long, value_name = "PATH")]
    kdlith: Option<PathBuf>,
    /// The vet fixture suite directory
    #[arg(long, value_name = "DIR", default_value = "tests/fixtures/vet")]
    suite: PathBuf,
    /// The compatibility corpus: the documents `schema-compat/` holds, beside the schema,
    /// run as the vet suite's `accept` category
    #[arg(long, value_name = "DIR", default_value = "schema-compat")]
    compat: PathBuf,
    /// The repository's schema directory, which the publication cases
    /// compare `webprobe schema --out` with
    #[arg(long, value_name = "DIR", default_value = "schema")]
    schema: PathBuf,
    /// The directory of the committed contracts, the JSON Schemas of the
    /// formats webprobe exchanges, which the jar cases hold documents
    /// and written jars to and the wire cases the session's lines
    #[arg(long, value_name = "DIR", default_value = "contracts")]
    contracts: PathBuf,
    /// The drive suite's session streams, whose every line the wire
    /// cases hold to the session contract
    #[arg(long, value_name = "DIR", default_value = "tests/fixtures/session")]
    session_suite: PathBuf,
    /// The session wire's outbound corpus, lines the contract must
    /// accept and lines it must refuse
    #[arg(
        long,
        value_name = "DIR",
        default_value = "tests/fixtures/session-contract"
    )]
    session_corpus: PathBuf,
    /// The drive suite's expectation list, whose session rows name the
    /// exit each session stream's case takes
    #[arg(
        long,
        value_name = "PATH",
        default_value = "tests/fixtures/drive/expect.txt"
    )]
    session_expect: PathBuf,
    /// The report fixture suite directory
    #[arg(long, value_name = "DIR", default_value = "tests/fixtures/report")]
    report_suite: PathBuf,
    /// The prune and pin fixture suite directory
    #[arg(long, value_name = "DIR", default_value = "tests/fixtures/prune")]
    prune_suite: PathBuf,
    /// The plan crate's refusal table, the list of codes that need fixtures
    #[arg(
        long,
        value_name = "PATH",
        default_value = "pkg/rs/plan/src/refusal.rs"
    )]
    refusals: PathBuf,
    /// Run only cases whose name starts with this prefix
    #[arg(long, value_name = "PREFIX", conflicts_with = "cases")]
    only: Option<String>,
    /// Keep each case's scratch directory and print its path
    #[arg(long)]
    keep: bool,
    /// Print every case as relmap-cases records and run none
    #[arg(long, conflicts_with_all = ["only", "keep", "cases"])]
    list: bool,
    /// Run only these cases, or `prune` for the whole prune suite
    #[arg(value_name = "CASE")]
    cases: Vec<String>,
}

/// The group the prune and pin suite's cases are handed as: its
/// witnessed tiers are a verdict over all of them together.
pub(crate) const PRUNE_GROUP: &str = "prune";

/// The unit a case is handed in: its own name, or the prune group.
pub(crate) fn group_of(name: &str) -> &str {
    match name.strip_prefix(PRUNE_GROUP) {
        Some(rest) if rest.starts_with('/') => PRUNE_GROUP,
        _ => name,
    }
}

/// What a run is handed: every case, the cases under a prefix, or
/// cases and groups by name.
pub(crate) enum Selection {
    All,
    Prefix(String),
    Named(BTreeSet<String>),
}

impl Selection {
    fn of(cli: &Cli) -> Self {
        match (&cli.only, cli.cases.is_empty()) {
            (Some(prefix), _) => Self::Prefix(prefix.clone()),
            (None, true) => Self::All,
            (None, false) => Self::Named(cli.cases.iter().cloned().collect()),
        }
    }

    /// Whether the case named `name` runs.
    pub(crate) fn takes(&self, name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Prefix(prefix) => name.starts_with(prefix.as_str()),
            Self::Named(names) => names.contains(name) || names.contains(group_of(name)),
        }
    }
}

/// The committed contracts directory the run reads its schemas from.
static CONTRACTS: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Every committed contract schema, read afresh.
pub(crate) fn contracts() -> Result<jsonschema::Registry, String> {
    let dir = CONTRACTS
        .get()
        .ok_or_else(|| "the contracts directory was never named".to_owned())?;
    jsonschema::Registry::load(dir)
}

/// Parse the arguments and run the suite.
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    let outcome = if cli.list {
        list(&cli).map(|()| true)
    } else {
        suite(&cli)
    };
    match outcome {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(why) => {
            eprintln!("webprobe-fixtures: {why}");
            ExitCode::from(2)
        }
    }
}

/// Every case of the three suites as relmap-cases records, protocol 1:
/// a vet or report case is a group of its own, the prune cases one
/// group. Each case is defined in the manifest that lists it, at the
/// path the suite was given as.
fn list(cli: &Cli) -> Result<(), String> {
    let mut records = Vec::new();
    for case in manifest::cases_with_compat(&cli.suite, &cli.compat)? {
        let home = if case.category == manifest::COMPAT_CATEGORY {
            &cli.compat
        } else {
            &cli.suite.join(&case.category)
        };
        records.push((case.name, home.join("expect.txt")));
    }
    for case in manifest::cases(&cli.report_suite)? {
        let at = cli.report_suite.join(&case.category).join("expect.txt");
        records.push((format!("report/{}", case.name), at));
    }
    for name in prune::names(&cli.prune_suite)? {
        records.push((name, cli.prune_suite.join("expect.txt")));
    }
    let dirs = wire::Dirs {
        session: cli.session_suite.clone(),
        session_exits: cli.session_expect.clone(),
        vet_session: cli.suite.join("session"),
        contracts: cli.contracts.clone(),
        corpus: cli.session_corpus.clone(),
    };
    records.extend(wire::names(&dirs)?);
    let hello = serde_json::json!({
        "type": "hello",
        "protocol": 1,
        "engine": "webprobe-fixtures",
        "engine_version": env!("CARGO_PKG_VERSION"),
        "select": "group",
        "deps": "none",
    });
    println!("{hello}");
    for (id, at) in &records {
        let record = serde_json::json!({
            "type": "case",
            "id": id,
            "at": { "path": at.to_string_lossy() },
            "group": group_of(id),
        });
        println!("{record}");
    }
    let end = serde_json::json!({ "type": "end", "cases": records.len(), "problems": 0 });
    println!("{end}");
    Ok(())
}

fn suite(cli: &Cli) -> Result<bool, String> {
    let start = Instant::now();
    let selection = Selection::of(cli);
    let (Some(binary), Some(replay)) = (&cli.binary, &cli.replay) else {
        return Err("a run needs --binary and --replay".to_owned());
    };
    let binary = binary
        .canonicalize()
        .map_err(|error| format!("{}: {error}", binary.display()))?;
    let bytes = fs::read(&binary).map_err(|error| format!("{}: {error}", binary.display()))?;
    let vet_suite = cli
        .suite
        .canonicalize()
        .map_err(|error| format!("{}: {error}", cli.suite.display()))?;
    let compat = cli
        .compat
        .canonicalize()
        .map_err(|error| format!("{}: {error}", cli.compat.display()))?;
    let schema_dir = cli
        .schema
        .canonicalize()
        .map_err(|error| format!("{}: {error}", cli.schema.display()))?;
    let contracts = cli
        .contracts
        .canonicalize()
        .map_err(|error| format!("{}: {error}", cli.contracts.display()))?;
    let _ = CONTRACTS.set(contracts.clone());
    let session_suite = cli
        .session_suite
        .canonicalize()
        .map_err(|error| format!("{}: {error}", cli.session_suite.display()))?;
    let session_exits = cli
        .session_expect
        .canonicalize()
        .map_err(|error| format!("{}: {error}", cli.session_expect.display()))?;
    let session_corpus = cli
        .session_corpus
        .canonicalize()
        .map_err(|error| format!("{}: {error}", cli.session_corpus.display()))?;
    let wire_dirs = wire::Dirs {
        session: session_suite,
        session_exits,
        vet_session: vet_suite.join("session"),
        contracts,
        corpus: session_corpus,
    };
    if let Some(kdlith) = &cli.kdlith {
        let kdlith = kdlith
            .canonicalize()
            .map_err(|error| format!("{}: {error}", kdlith.display()))?;
        publication::use_kdlith(kdlith);
    }
    let replay = replay
        .canonicalize()
        .map_err(|error| format!("{}: {error}", replay.display()))?;
    let replay_bytes =
        fs::read(&replay).map_err(|error| format!("{}: {error}", replay.display()))?;
    let report_suite = cli
        .report_suite
        .canonicalize()
        .map_err(|error| format!("{}: {error}", cli.report_suite.display()))?;
    println!("binary {} sha256 {}", binary.display(), run::sha256(&bytes));
    println!(
        "replay {} sha256 {}",
        replay.display(),
        run::sha256(&replay_bytes)
    );
    println!("suite {}", vet_suite.display());
    println!("compat {}", compat.display());
    println!("report suite {}", report_suite.display());

    let roots_before: Vec<bool> = REAL_LEDGER_ROOTS
        .iter()
        .map(|root| Path::new(root).exists())
        .collect();
    // The vet suite's one tree: its own categories and, as `accept`,
    // the compatibility corpus, so a case reads both from one root.
    let scratch = scratch_root()?;
    let suite = scratch.join("suite");
    run::copy_tree(&vet_suite, &suite)?;
    run::copy_tree(&compat, &suite.join(manifest::COMPAT_CATEGORY))?;
    let cases = manifest::cases(&suite)?;
    let defects = manifest::defects(&suite)?;
    let coverage = manifest::coverage(&suite)?;
    let codes = manifest::refusal_codes(&cli.refusals)?;
    let mut failures = census(&suite, &cases, &defects)?;
    failures.extend(covered(&codes, &coverage, &cases));

    let prune_suite = cli
        .prune_suite
        .canonicalize()
        .map_err(|error| format!("{}: {error}", cli.prune_suite.display()))?;
    // A name the suites do not hold refuses the whole run: a batch is
    // never judged short of a case it was handed.
    if let Selection::Named(names) = &selection {
        let mut known: BTreeSet<String> = cases.iter().map(|case| case.name.clone()).collect();
        known.extend(report::names(&report_suite)?);
        known.extend(prune::names(&prune_suite)?);
        known.extend(wire::names(&wire_dirs)?.into_iter().map(|(name, _)| name));
        known.insert(PRUNE_GROUP.to_owned());
        if let Some(unknown) = names.iter().find(|name| !known.contains(*name)) {
            return Err(format!("no suite holds a case {unknown}"));
        }
    }

    let selected: Vec<&Case> = cases
        .iter()
        .filter(|case| selection.takes(&case.name))
        .collect();
    let fault_so = compile_fault_preload(&suite, &selected, &scratch)?;
    let mut passed = 0;
    let mut defect_cases = Vec::new();
    let mut per_category: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (index, case) in selected.iter().enumerate() {
        let dir = scratch.join(format!("case-{index:03}"));
        let outcome = one(&binary, &schema_dir, &fault_so, &suite, case, &dir);
        let tally = per_category.entry(&case.category).or_default();
        tally.0 += 1;
        match outcome {
            Ok(note) => {
                tally.1 += 1;
                passed += 1;
                if let Some(defect) = case.option("defect") {
                    defect_cases.push(format!("{} [{defect}]", case.name));
                    println!("pass  {}  KNOWN-UPSTREAM-DEFECT {defect}{note}", case.name);
                } else {
                    println!("pass  {}{note}", case.name);
                }
            }
            Err(why) => {
                println!("FAIL  {}  {why}", case.name);
                failures.push(format!("{}: {why}", case.name));
            }
        }
        if cli.keep {
            println!("      scratch {}", dir.display());
        } else {
            let _ = fs::remove_dir_all(&dir);
        }
    }
    let report = report::suite(
        &replay,
        &binary,
        &report_suite,
        &cases,
        &selection,
        &scratch,
        cli.keep,
    )?;
    failures.extend(report.failures);
    let pruned = prune::suite(&binary, &prune_suite, &selection, &scratch, cli.keep)?;
    failures.extend(pruned.failures);
    let wired = wire::suite(&wire_dirs, &selection)?;
    failures.extend(wired.failures);
    let total = selected.len() + report.selected + pruned.selected + wired.selected;
    let passed = passed + report.passed + pruned.passed + wired.passed;
    if total == 0 {
        failures.push("zero cases selected; an empty run is never a pass".to_owned());
    }
    for (root, existed) in REAL_LEDGER_ROOTS.iter().zip(roots_before) {
        if !existed && Path::new(root).exists() {
            failures.push(format!("the suite created the real ledger root {root}"));
        }
    }
    if !cli.keep {
        fs::remove_dir_all(&scratch).map_err(|error| format!("{}: {error}", scratch.display()))?;
    }

    println!();
    for (category, (total, ok)) in &per_category {
        println!("category {category}: {ok}/{total} passed");
    }
    for (set, (total, ok)) in &report.per_set {
        println!("report set {set}: {ok}/{total} passed");
    }
    let ledger: Vec<String> = report
        .ledger
        .iter()
        .map(|(state, count)| format!("{state} {count}"))
        .collect();
    println!("reachability ledger: {}", ledger.join(", "));
    for case in &defect_cases {
        println!("known upstream defect, asserted as refused: {case}");
    }
    let retired = coverage.iter().filter(|row| row.retired.is_some()).count();
    println!(
        "refusal codes: {} declared, {} with a fixture ({} through an earlier stage, {} retired)",
        codes.len(),
        coverage.len() - retired,
        coverage.iter().filter(|row| row.via.is_some()).count(),
        retired
    );
    for failure in &failures {
        println!("failure: {failure}");
    }
    let verdict = failures.is_empty();
    println!(
        "{total} cases, {passed} passed, {} failed, {} known upstream defects, {:.2}s: {}",
        total - passed,
        defect_cases.len(),
        start.elapsed().as_secs_f64(),
        if verdict { "PASS" } else { "FAIL" }
    );
    Ok(verdict)
}

/// The default ledger roots; every case points the binary elsewhere.
const REAL_LEDGER_ROOTS: [&str; 2] = ["/run/webprobe", "/tmp/webprobe"];

/// Compile the suite's fault-injection preload library when any
/// selected case injects one: `rustc` turns the committed support
/// file into the `LD_PRELOAD` library the cases arm, built into the
/// run's scratch and never checked in.
fn compile_fault_preload(
    suite: &Path,
    selected: &[&Case],
    scratch: &Path,
) -> Result<Option<PathBuf>, String> {
    if !selected.iter().any(|case| case.option("fault").is_some()) {
        return Ok(None);
    }
    let source = suite.join("fault").join("preload.rs");
    let output = scratch.join("libwebprobe_fault_preload.so");
    let built = std::process::Command::new("rustc")
        .arg("--edition=2024")
        .arg("--crate-type=cdylib")
        .arg("-o")
        .arg(&output)
        .arg(&source)
        .output()
        .map_err(|error| format!("rustc (the fault cases need it): {error}"))?;
    if !built.status.success() {
        return Err(format!(
            "rustc {}: {}",
            source.display(),
            String::from_utf8_lossy(&built.stderr)
        ));
    }
    println!(
        "fault preload {} from {}",
        output.display(),
        source.display()
    );
    Ok(Some(output))
}

/// The encodings and levels, as the command line spells them. The
/// harness transcribes them rather than importing the product's.
const FORMATS: [&str; 3] = ["text", "ndjson", "json"];
const LEVELS: [&str; 4] = ["quiet", "steps", "trace", "debug"];

/// Run one case in `dir` and compare. `Ok` carries a short note. A case
/// marked `levels=all` runs at every format and level, each in its own
/// scratch, and every run must meet the same expectation.
fn one(
    binary: &Path,
    schema: &Path,
    fault_so: &Option<PathBuf>,
    suite: &Path,
    case: &Case,
    dir: &Path,
) -> Result<String, String> {
    if case.category == library::CATEGORY {
        return library::one(suite, case, dir);
    }
    if case.category == contract::CATEGORY {
        return contract::one(suite, schema, case);
    }
    if case.category == jar::CATEGORY {
        return jar::one(suite, case);
    }
    if case.category == publication::CATEGORY {
        let inputs = publication::Inputs { binary, schema };
        return publication::one(&inputs, suite, case, dir);
    }
    match case.option("levels") {
        None => {
            let note = one_at(binary, fault_so, suite, case, dir, &[]).1?;
            records_at_trace(binary, fault_so, suite, case, dir)?;
            Ok(note)
        }
        Some("all") => {
            let mut exits = Vec::new();
            let mut problems = Vec::new();
            for format in FORMATS {
                for level in LEVELS {
                    let at = dir.join(format!("{format}-{level}"));
                    let flags = [
                        "--format".to_owned(),
                        format.to_owned(),
                        "--level".to_owned(),
                        level.to_owned(),
                    ];
                    let (exit, verdict) = one_at(binary, fault_so, suite, case, &at, &flags);
                    let exit = exit.map_or("signal".to_owned(), |code| code.to_string());
                    exits.push(format!("{format}/{level}={exit}"));
                    if let Err(why) = verdict {
                        problems.push(format!("{format}/{level}: {why}"));
                    }
                }
            }
            if problems.is_empty() {
                Ok(format!("  levels {}", exits.join(" ")))
            } else {
                Err(problems.join("; "))
            }
        }
        Some(other) => Err(format!("levels={other} is not `all`")),
    }
}

/// Rerun a case that leaves a run tree at ndjson/trace and json/trace,
/// so each stream is compared byte for byte with its record file. A
/// `levels=all` case covers both within its twelve runs.
fn records_at_trace(
    binary: &Path,
    fault_so: &Option<PathBuf>,
    suite: &Path,
    case: &Case,
    dir: &Path,
) -> Result<(), String> {
    // A case that pins its run directories, its argv, its file-size
    // limit, its fault injection, its signal or how long it waits runs
    // no comparison: those are its subject. A waiting case ends with no
    // grant, as the cases that refuse a tampered install do, whose
    // streams are compared; rerunning it would repeat only the wait.
    if case.option("runs").is_some()
        || case.option("min-ms").is_some()
        || case.option("args").is_some()
        || case.option("fsize").is_some()
        || case.option("fault").is_some()
        || case.option("probe-broken").is_some()
        || case.option("signal").is_some()
        || case.exit == 6
    {
        return Ok(());
    }
    let mut problems = Vec::new();
    for format in ["ndjson", "json"] {
        let flags = [
            "--format".to_owned(),
            format.to_owned(),
            "--level".to_owned(),
            "trace".to_owned(),
        ];
        let at = dir.join(format!("{format}-trace"));
        if let Err(why) = one_at(binary, fault_so, suite, case, &at, &flags).1 {
            problems.push(format!("{format}/trace: {why}"));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// One run of a case with `extra` flags: the observed exit, beside the
/// comparison against the expectation.
fn one_at(
    binary: &Path,
    fault_so: &Option<PathBuf>,
    suite: &Path,
    case: &Case,
    dir: &Path,
    extra: &[String],
) -> (Option<i32>, Result<String, String>) {
    let copy = dir.join("suite");
    if let Err(why) = run::copy_tree(suite, &copy) {
        return (None, Err(why));
    }
    match run::run(binary, fault_so.as_deref(), &copy, case, dir, extra) {
        Ok(observed) => (observed.exit, compare(case, &observed, &copy, extra)),
        Err(why) => (None, Err(why)),
    }
}

fn compare(
    case: &Case,
    observed: &run::Observed,
    copy: &Path,
    extra: &[String],
) -> Result<String, String> {
    let mut problems = observed.environment.clone();
    if observed.exit != Some(case.exit) {
        problems.push(format!(
            "exit {} (expected {})",
            observed
                .exit
                .map_or("signal".to_owned(), |code| code.to_string()),
            case.exit
        ));
    }
    let text = !extra.iter().any(|flag| flag == "ndjson" || flag == "json");
    let mut expected = case.codes.clone();
    // `step-code=CODE`: the code of the step a run ended on, which only
    // the structured encodings spell.
    if !text && let Some(code) = case.option("step-code") {
        expected.push(code.to_owned());
    }
    expected.sort();
    if observed.codes != expected {
        problems.push(format!(
            "codes [{}] (expected [{}])",
            observed.codes.join(","),
            expected.join(",")
        ));
    }
    // Text expectations hold only where the encoding is text.
    for (key, stream) in [("stdout", &observed.stdout), ("stderr", &observed.stderr)] {
        if text
            && let Some(needle) = case.option(key)
            && !stream.contains(needle)
        {
            problems.push(format!("{key} lacks {needle:?}"));
        }
    }
    if text
        && let Some(needle) = case.option("stderr-also")
        && !observed.stderr.contains(needle)
    {
        problems.push(format!("stderr lacks {needle:?}"));
    }
    // `stderr-lacks=TEXT`: the inverse of `stderr-also=`, for a statement
    // a later build must no longer make.
    if text
        && let Some(needle) = case.option("stderr-lacks")
        && observed.stderr.contains(needle)
    {
        problems.push(format!("stderr holds {needle:?}"));
    }
    if let Some(min) = case.option("min-ms")
        && min
            .parse::<u128>()
            .is_ok_and(|min| observed.duration.as_millis() < min)
    {
        problems.push(format!(
            "took {} ms, expected at least {min}",
            observed.duration.as_millis()
        ));
    }
    // `max-ms=<n>`: the run ended within its bound. A step that waits
    // for something that never comes ends by hanging, which no exit
    // code shows; this names it.
    if let Some(max) = case.option("max-ms")
        && max
            .parse::<u128>()
            .is_ok_and(|max| observed.duration.as_millis() > max)
    {
        problems.push(format!(
            "took {} ms, expected at most {max}",
            observed.duration.as_millis()
        ));
    }
    if let Some(needle) = case.option("stdout-lacks")
        && observed.stdout.contains(needle)
    {
        problems.push(format!("stdout holds {needle:?}"));
    }
    if problems.is_empty() {
        Ok(format!(
            "  exit {}  {}ms",
            case.exit,
            observed.duration.as_millis()
        ))
    } else {
        let first = observed
            .stderr
            .lines()
            .next()
            .unwrap_or("")
            .replace(&*copy.to_string_lossy(), "<suite>");
        Err(format!("{}; stderr: {first}", problems.join("; ")))
    }
}

/// Every document in the suite is a case, a coverage fixture or a
/// declared support file, and every defect marker names a known defect.
fn census(
    suite: &Path,
    cases: &[Case],
    defects: &BTreeMap<String, String>,
) -> Result<Vec<String>, String> {
    let mut failures = Vec::new();
    let mut names = BTreeSet::new();
    for case in cases {
        if !names.insert(&case.name) {
            failures.push(format!("{}: case listed twice", case.name));
        }
        if let Some(defect) = case.option("defect")
            && !defects.contains_key(defect)
        {
            failures.push(format!(
                "{}: defect {defect} is not in defects.txt",
                case.name
            ));
        }
        let doc = suite
            .join(&case.category)
            .join(case.option("doc").unwrap_or(&case.id));
        if !doc.is_file() {
            failures.push(format!(
                "{}: document {} does not exist",
                case.name,
                doc.display()
            ));
        }
    }
    let used: BTreeSet<PathBuf> = cases
        .iter()
        .map(|case| {
            suite
                .join(&case.category)
                .join(case.option("doc").unwrap_or(&case.id))
        })
        .collect();
    let mut stack = vec![suite.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|error| format!("{}: {error}", dir.display()))?;
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            let kind = entry.file_type().map_err(|error| error.to_string())?;
            if kind.is_dir() {
                stack.push(path);
                continue;
            }
            let support = path.components().any(|part| {
                matches!(
                    part.as_os_str().to_str(),
                    Some("frags" | "many" | "sub" | "outside" | "manifests")
                )
            }) || path
                .file_name()
                .is_some_and(|name| name == "webprobe-providers.kdl");
            let is_doc = path.extension().is_some_and(|ext| ext == "kdl");
            if is_doc && !kind.is_symlink() && !support && !used.contains(&path) {
                failures.push(format!("{} is in no expect.txt", path.display()));
            }
        }
    }
    Ok(failures)
}

/// Every declared refusal code has a coverage row whose fixture is a
/// case expecting that code, the earlier-stage code it names, or a
/// `retired=<date>` marker saying no document can produce it today.
fn covered(codes: &[String], coverage: &[Coverage], cases: &[Case]) -> Vec<String> {
    let mut failures = Vec::new();
    let declared: BTreeSet<&str> = codes.iter().map(String::as_str).collect();
    let mut rows: BTreeMap<&str, &Coverage> = BTreeMap::new();
    for row in coverage {
        if !declared.contains(row.code.as_str()) {
            failures.push(format!(
                "coverage: {} is not a declared refusal code",
                row.code
            ));
        }
        if rows.insert(&row.code, row).is_some() {
            failures.push(format!("coverage: {} is listed twice", row.code));
        }
    }
    for code in codes {
        let Some(row) = rows.get(code.as_str()) else {
            failures.push(format!("coverage: refusal code {code} has no fixture"));
            continue;
        };
        // A retired row needs no fixture: its guard is armed but no
        // document can produce the code today.
        if row.retired.is_some() {
            continue;
        }
        let want = row.via.as_deref().unwrap_or(code);
        let case = cases.iter().find(|case| {
            let doc = Path::new(&case.category).join(case.option("doc").unwrap_or(&case.id));
            doc == Path::new(&row.fixture)
        });
        match case {
            None => failures.push(format!("coverage: {code}: {} is not a case", row.fixture)),
            Some(case) if case.exit != 2 || !case.codes.iter().any(|c| c == want) => {
                failures.push(format!(
                    "coverage: {code}: {} does not expect exit 2 with {want}",
                    row.fixture
                ))
            }
            Some(_) => {}
        }
    }
    failures
}

/// A fresh directory for this run's scratch, under the system temporary
/// directory.
fn scratch_root() -> Result<PathBuf, String> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_millis();
    let dir =
        std::env::temp_dir().join(format!("webprobe-fixtures-{millis}-{}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|error| format!("{}: {error}", dir.display()))?;
    Ok(dir)
}

mod library {
    //! The library cases: documents vetted in process through the
    //! `webprobe-vet` crate, as an embedding host vets them, with the host
    //! hooks a case names instead of the binary's. A case reads its
    //! document from the `library` category, and its options choose:
    //!
    //! - `fs=none` vets over [`webprobe_vet::NoFs`], which reads nothing;
    //!   the default is the native filesystem, rooted at the case's copy of
    //!   the category;
    //! - `deny=<item>+<item>` denies items by policy: `host-reads`, `serve`,
    //!   `import`, `eval`, `har`;
    //! - `max-reserve=<MiB>:<millicores>` caps a `reserve`;
    //! - `origin=<label>:<line>:<column>` vets the document as a subtree of
    //!   the file `label`, starting there.
    //!
    //! The exit is 0 for an accepted document, 2 for a refused one and 4 for
    //! a fault, the codes the refusals' as a set. Beyond them a case may
    //! expect `sites=<label>:<line>:<column>,…`, the refusals' sites in
    //! order; `names=<item>,…`, each named in a refusal's message as
    //! `` `item` ``; and `needs=<verb>:<path>,…`, the host reads the report
    //! lists, in order.

    use std::path::Path;

    use webprobe_vet_cases::{native_fs, observe};

    use crate::manifest::Case;
    use crate::run;

    /// The category whose cases run in process.
    pub(crate) const CATEGORY: &str = "library";

    /// Run one library case in `dir`. The run itself is
    /// `webprobe_vet_cases::observe`, the function the WASI runner
    /// calls too; the case's expectations are judged here.
    pub(crate) fn one(suite: &Path, case: &Case, dir: &Path) -> Result<String, String> {
        let root = dir.join("root");
        run::copy_tree(&suite.join(&case.category), &root)?;
        let root = root
            .canonicalize()
            .map_err(|error| format!("{}: {error}", root.display()))?;
        let observation = observe(
            &root,
            &case.id,
            &|key| case.option(key).map(str::to_owned),
            native_fs(),
        )?;
        let exit = observation.exit;
        let mut problems = Vec::new();
        if exit != case.exit {
            problems.push(format!("exit {exit} (expected {})", case.exit));
        }
        let codes = observation.codes();
        let mut expected = case.codes.clone();
        expected.sort();
        if codes != expected {
            problems.push(format!(
                "codes [{}] (expected [{}])",
                codes.join(","),
                expected.join(",")
            ));
        }
        if let Some(want) = case.option("sites") {
            let sites = observation.sites();
            if sites.join(",") != want {
                problems.push(format!("sites [{}] (expected [{want}])", sites.join(",")));
            }
        }
        if let Some(names) = case.option("names") {
            for name in names.split(',') {
                let quoted = format!("`{name}`");
                if !observation
                    .refusals
                    .iter()
                    .any(|refusal| refusal.4.contains(&quoted))
                {
                    problems.push(format!("no refusal names {quoted}"));
                }
            }
        }
        if let Some(want) = case.option("needs") {
            if observation.needs.join(",") != want {
                problems.push(format!(
                    "needs [{}] (expected [{want}])",
                    observation.needs.join(",")
                ));
            }
        }
        if problems.is_empty() {
            Ok(format!("  library exit {exit}"))
        } else {
            Err(problems.join("; "))
        }
    }
}
