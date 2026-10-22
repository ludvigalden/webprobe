//! Replays one outcome script through the report crate and exits with
//! the verdict's code. The script is a fixture-suite input only.

mod script;

use std::fs;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use webprobe_report::{
    Emitter, Event, Format, Level, Run, RunMeta, Summary, Verdict, VerdictRecord,
};

/// The tool's own failure: an unreadable or malformed script, or a run
/// directory it could not write. Outside the exit table, so it is never
/// mistaken for a computed code.
const TOOL_FAILURE: u8 = 125;

const HELP: &str = "\
usage: webprobe-report-replay [--format F --level L] <SCRIPT>

Builds one run from the outcome script, computes its verdict with the
report crate, prints the verdict to stdout, writes it to a run
directory under $XDG_STATE_HOME/webprobe-report-replay/runs/, and exits
with the verdict's code. $XDG_STATE_HOME must be set; there is no
fallback location. A script or run directory problem exits 125.

With --format (text, ndjson, json) and --level (quiet, steps, trace,
debug), stdout and stderr carry the run's events through the report
crate's emitter instead of the verdict record; the run directory still
receives the record.

Script lines (`#` starts a comment):
  step <status> <check|-> [<code>] [cell=N] [cause=C] [ms=N] [as=NAME] [path=P]
      status: ok FAIL warn error not-run; cause: branch aborted-page bail
  elision duration-wait <ms> reason=R | elision optional-miss <code>
    | elision eval [init-script] reason=R      (declared on the step above)
  cell run|bail|infra <key=value>...           (cells are numbered from 0)
  limit <limitation> | limit each-truncated <items>
  note <kind> <text...>                         (flow queue lease class net locator console cdp driver)
  usage | refused | infra <code> | interrupted <code> | leak <hits>
  step options for presentation: node=N value=V show=S report=yes
";

/// Parse the arguments, replay the script and exit with its code.
pub fn run() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (script, output) = match args.as_slice() {
        [flag] if flag == "--help" || flag == "-h" => {
            print!("{HELP}");
            return ExitCode::SUCCESS;
        }
        [path] if !path.starts_with('-') => (PathBuf::from(path), None),
        [f, format, l, level, path]
            if f == "--format" && l == "--level" && !path.starts_with('-') =>
        {
            let Some(format) = Format::from_spelling(format) else {
                return failure(&format!("unknown format {format:?}"));
            };
            let Some(level) = Level::from_spelling(level) else {
                return failure(&format!("unknown level {level:?}"));
            };
            (PathBuf::from(path), Some((format, level)))
        }
        _ => return failure(&format!("expected one script path\n\n{HELP}")),
    };
    match replay(&script, output) {
        Ok(code) => ExitCode::from(code),
        Err(why) => failure(&why),
    }
}

fn failure(why: &str) -> ExitCode {
    eprintln!("webprobe-report-replay: {why}");
    ExitCode::from(TOOL_FAILURE)
}

fn replay(path: &Path, output: Option<(Format, Level)>) -> Result<u8, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let script = script::parse(&text).map_err(|why| format!("{}:{why}", path.display()))?;
    let run = &script.run;
    let (verdict, summary) = run
        .summary(RunMeta::default())
        .map_err(|error| error.to_string())?;
    let record = render(run, &verdict, &summary);
    persist(path, &record)?;
    match output {
        None => {
            print!("{record}");
            std::io::stdout()
                .flush()
                .map_err(|error| format!("stdout: {error}"))?;
        }
        Some((format, level)) => {
            let mut emitter = Emitter::new(format, level, std::io::stdout(), std::io::stderr());
            for event in script.events() {
                emitter
                    .emit(event)
                    .map_err(|error| format!("output: {error}"))?;
            }
            emitter
                .emit(Event::verdict(VerdictRecord::from_summary(
                    &verdict, &summary,
                )))
                .map_err(|error| format!("output: {error}"))?;
            emitter
                .finish()
                .map_err(|error| format!("output: {error}"))?;
        }
    }
    Ok(verdict.exit().code())
}

fn render(run: &Run, verdict: &Verdict, summary: &Summary) -> String {
    let exit = verdict.exit();
    let cause = verdict.cause();
    let counts = run.counts();
    let mut out = format!(
        "exit {} {}\ncause {} {}\nreason {}\ncounts executed={} ok={} fail={} warn={} error={} not-run={}\n",
        exit.code(),
        exit.name(),
        exit.name(),
        cause.code().map_or("-", |code| code.spelling()),
        verdict.precedence_reason(),
        counts.executed(),
        counts.ok(),
        counts.fail(),
        counts.warn(),
        counts.error(),
        counts.not_run(),
    );
    let not_run = summary.not_run;
    let elisions = summary.elisions;
    out.push_str(&format!(
        "sites {}\nnot-run branch={} aborted-page={} bail={} unattributed={}\n\
         duration waits: {} ({} ms)\noptional misses: {}\neval uses: {} (init-script {})\n\
         matrix cells skipped: {} of {}\n",
        counts.sites(),
        not_run.branch,
        not_run.aborted_page,
        not_run.bail,
        not_run.unattributed,
        elisions.duration_waits,
        elisions.duration_wait_ms,
        elisions.optional_misses,
        elisions.eval_uses,
        elisions.init_scripts,
        elisions.cells_skipped,
        elisions.cells,
    ));
    let limits: Vec<String> = summary.limits.iter().map(ToString::to_string).collect();
    if limits.is_empty() {
        out.push_str("limits none\n");
    } else {
        out.push_str(&format!("limits {}\n", limits.join("; ")));
    }
    for entry in &summary.declared {
        out.push_str(&format!("elision {} {}\n", entry.seq, entry.elision));
    }
    for cell in &summary.cells {
        out.push_str(&format!(
            "cell {} {} checks={} vacuous={}{}\n",
            cell.id,
            cell.status,
            cell.checks.executed(),
            if cell.vacuous { "yes" } else { "no" },
            cell.elision
                .as_ref()
                .map_or_else(String::new, |e| format!(" elision {e}")),
        ));
    }
    for seq in &summary.suspect_zero_duration {
        out.push_str(&format!("suspect-zero-duration {seq}\n"));
    }
    out
}

/// Write the verdict to a fresh run directory under the caller's state
/// home, never anywhere the caller did not name.
fn persist(script: &Path, record: &str) -> Result<(), String> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .filter(|value| !value.is_empty())
        .ok_or("XDG_STATE_HOME is not set; replay run directories have no fallback location")?;
    let stem = script
        .file_stem()
        .map_or_else(|| "script".into(), |stem| stem.to_string_lossy());
    let dir = Path::new(&state)
        .join("webprobe-report-replay")
        .join("runs")
        .join(format!("{stem}-{}", std::process::id()));
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|error| format!("{}: {error}", dir.display()))?;
    let file = dir.join("verdict.txt");
    fs::write(&file, record).map_err(|error| format!("{}: {error}", file.display()))
}
