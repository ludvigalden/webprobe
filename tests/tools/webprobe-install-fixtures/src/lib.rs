//! The install suite runs the built `webprobe` binary black-box against
//! a scratch install root, a scratch ledger and a `file://` fixture
//! manifest built from committed archive specs. No network is used.

mod archive;
mod case;

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use clap::Parser;

#[derive(Parser)]
#[command(
    name = "webprobe-install-fixtures",
    about = "Run the browsers install, list and prune fixture suite",
    long_about = "Run the browsers install, list and prune fixture suite against a built \
        webprobe binary.\n\n\
        Every case runs in its own scratch directory under the system \
        temporary directory with an empty environment apart from PATH, \
        HOME, TMPDIR, XDG_DATA_HOME, WEBPROBE_LEDGER and \
        WEBPROBE_BROWSERS_HOME (and XDG_CACHE_HOME or \
        PLAYWRIGHT_BROWSERS_PATH where a case sets one), all pointing into \
        the scratch directory. Artifacts are built from the archive specs \
        and pinned by a local manifest passed with --manifest-file. The \
        version probe runs under a real grant, so the host needs a \
        delegated cgroup v2 hierarchy. The run exits 1 on any mismatch, on \
        zero selected cases, on an unused archive spec, or on an install \
        code or prune refusal no case witnesses, and 2 when the suite \
        cannot be read."
)]
struct Cli {
    /// The webprobe binary to exercise
    #[arg(long, value_name = "PATH")]
    binary: PathBuf,
    /// The install fixture suite directory
    #[arg(long, value_name = "DIR", default_value = "tests/fixtures/install")]
    suite: PathBuf,
    /// Run only cases whose name starts with this prefix
    #[arg(long, value_name = "PREFIX")]
    only: Option<String>,
    /// Keep each case's scratch directory and print its path
    #[arg(long)]
    keep: bool,
}

/// Every install code the suite must witness through the binary.
const WITNESSED: [&str; 6] = [
    "browser-checksum-mismatch",
    "browser-install-unverifiable",
    "browser-install-busy",
    "browser-path-shared-cache",
    "browser-install-missing",
    "browser-served-refused",
];

pub fn run() -> ExitCode {
    let cli = Cli::parse();
    match suite(&cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(why) => {
            eprintln!("webprobe-install-fixtures: {why}");
            ExitCode::from(2)
        }
    }
}

fn suite(cli: &Cli) -> Result<bool, String> {
    if std::env::consts::OS != "linux" {
        return Err("the install suite runs on linux only".to_owned());
    }
    let binary = cli
        .binary
        .canonicalize()
        .map_err(|e| format!("{}: {e}", cli.binary.display()))?;
    let cases = case::load(&cli.suite.join("expect.txt"))?;
    let selected: Vec<&case::Case> = cases
        .iter()
        .filter(|case| cli.only.as_deref().is_none_or(|p| case.name.starts_with(p)))
        .collect();
    if selected.is_empty() {
        println!("FAIL no case selected; an empty run is never a pass");
        return Ok(false);
    }
    let mut failed = 0usize;
    let mut witnessed = BTreeSet::new();
    let started = Instant::now();
    for case in &selected {
        let begun = Instant::now();
        match case::run(case, &binary, &cli.suite, cli.keep) {
            Ok(outcome) if outcome.problems.is_empty() => {
                witnessed.extend(outcome.codes);
                println!(
                    "ok   {} exit={} ({} ms)",
                    case.name,
                    case.exit,
                    begun.elapsed().as_millis()
                );
            }
            Ok(outcome) => {
                failed += 1;
                println!("FAIL {}: {}", case.name, outcome.problems.join("; "));
            }
            Err(why) => {
                failed += 1;
                println!("FAIL {}: {why}", case.name);
            }
        }
    }
    if cli.only.is_none() {
        let used: BTreeSet<String> = cases.iter().flat_map(|c| c.specs()).collect();
        let dir = cli.suite.join("archives");
        let entries = fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(stem) = name.strip_suffix(".spec")
                && !used.contains(stem)
            {
                failed += 1;
                println!("FAIL archive spec {name} is used by no case");
            }
        }
        for code in WITNESSED.iter().chain(&case::REFUSALS) {
            if !witnessed.contains(*code) {
                failed += 1;
                println!("FAIL no passing case witnesses {code}");
            }
        }
    }
    println!(
        "install suite: {} cases, {} failed, {} ms; codes witnessed: {}",
        selected.len(),
        failed,
        started.elapsed().as_millis(),
        witnessed.into_iter().collect::<Vec<_>>().join(", ")
    );
    Ok(failed == 0)
}
