//! Replays one outcome script through the report crate and exits with
//! the verdict's code. The script is a fixture-suite input only.

mod script;

use std::fs;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use webprobe_report::{
    Code, Condition, Emitter, Event, Format, LeakScan, Level, Limitation, RedactionFailed, RunMeta,
    RunTree, Secrets, Summary, Verdict, VerdictRecord,
};

/// The tool's own failure: an unreadable or malformed script, or a run
/// directory it could not write. Outside the exit table, so it is never
/// mistaken for a computed code.
const TOOL_FAILURE: u8 = 125;

/// A redaction or leak-scan step of the run itself failed: infra, never
/// a pass-through.
const REDACTION_FAILED: u8 = 4;

const HELP: &str = "\
usage: webprobe-report-replay [--format F --level L] <SCRIPT>

Builds one run from the outcome script, computes its verdict with the
report crate, prints the verdict to stdout, writes it to a run
directory under $XDG_STATE_HOME/webprobe-report-replay/runs/, and exits
with the verdict's code. $XDG_STATE_HOME must be set; there is no
fallback location. A script or run directory problem exits 125.

The run directory also receives the record files a real run leaves:
events.ndjson, result.json (both through the report crate's own
recorder, at trace level) and a final run.json — so a replayed run can
be compared by `webprobe diff` like a captured one.

With --format (text, ndjson, json, agent) and --level (quiet, steps,
trace, debug), stdout and stderr carry the run's events through the
report crate's emitter instead of the verdict record; the run directory
still receives the record.

Script lines (`#` starts a comment):
  step <status> <check|-> [<code>] [cell=N] [cause=C] [ms=N] [as=NAME] [path=P]
      status: ok FAIL warn error not-run; cause: branch aborted-page bail
  elision duration-wait <ms> reason=R | elision optional-miss <code>
    | elision eval [init-script] reason=R      (declared on the step above)
  cell run|bail|infra <key=value>...           (cells are numbered from 0)
  limit <limitation> | limit each-truncated <items> | limit append-truncated <items>
  note <kind> <text...>                         (flow queue lease class net locator console cdp driver)
  progress queue position <n> [ahead=L/P/C,...] [budget=B]   (structured progress;
    | progress queue backfilled <by> <count>                 `_` in B is a space)
    | progress queue granted <id> <ms> | progress queue refused <code> <message...>
    | progress queue timeout <ms> | progress lease granted|released|revoked <id>
  queued <ms> granted|refused|timeout           (the summary's queue time and outcome)
  purpose check|extract                         (what the document declared it is for)
  captured <n>                                  (required captures that executed)
  cache-key version=V document=H schema=S browser=CLASS/ENGINE/VERSION/VARIANT|none
      [set=NAME=VALUE] [host-file=PATH:SHA256] [withhold=FACT]   (prints `cache_key <key|null>`;
      FACT: secret-set env-or-provider browser-override host-map profile-reuse not-clean)
  usage | refused | infra <code> | interrupted <code> | leak <hits>
  secret <name> <source> <value>                (capture param let provider env)
  taint <name> <derived>                        (a value interpolated from <name>)
  artifact <name> <text...>                     (a text artifact in the run directory)
  artifact-bytes <name> <count>                 (a text artifact of <count> filler bytes)
  step options for presentation: node=N value=V show=S report=yes
      label=L expected=OP:VALUE[:TOL]
  step options for a capture (after as=): type=T bytes=N media=M inline=TEXT
      saved=REL:SHA256 truncated=yes withheld=yes secret=yes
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

fn redaction_failed(why: &str) -> u8 {
    eprintln!("webprobe-report-replay: redaction-failed: {why}");
    REDACTION_FAILED
}

fn replay(path: &Path, output: Option<(Format, Level)>) -> Result<u8, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut script = script::parse(&text).map_err(|why| format!("{}:{why}", path.display()))?;
    let secrets = std::mem::take(&mut script.secrets);
    if !secrets.is_empty() {
        // Binary artifacts cannot be scanned, so the verdict says so
        // whenever a secret is bound.
        script.run.declare(Limitation::BinaryArtifactsUnscanned);
    }
    // A run whose records contradict themselves is refused before
    // anything is persisted.
    script.run.verdict().map_err(|error| error.to_string())?;
    script
        .run
        .summary(queue_meta(&script))
        .map_err(|error| error.to_string())?;
    // Every event passes the funnel once before anything is persisted,
    // so a redaction failure is infra in every mode, never a pass.
    if let Err(why) = dry_funnel(&script, &secrets) {
        return Ok(redaction_failed(&why));
    }
    let tree = run_tree(path)?;
    let dir = tree.path().to_path_buf();
    // A declared artifact that is not in the tree after the writes is
    // a persistence failure: the run is never green without it.
    let names: Vec<String> = script
        .artifacts
        .iter()
        .map(|(name, _)| format!("artifacts/{name}"))
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let written = write_artifacts(&tree, &script.artifacts);
    if written.is_err() || !tree.absent(&names).is_empty() {
        if let Err(why) = written {
            eprintln!("webprobe-report-replay: persistence-failed: {why}");
        }
        script.run.raise(Condition::Infra(Code::PersistenceFailed));
    }
    let scan_result = match leak_scan(&dir, &script.artifacts, &secrets) {
        Ok(scan) => scan,
        Err(code) => return Ok(code),
    };
    // The leak scan ran; record its hits on the run so the verdict
    // carries them, then fill the summary's leak fields. A script's
    // `leak` line records hits from a scan it does not replay.
    if let Scan::Hit { hits } = scan_result {
        script.run.leak_hits(hits);
    }
    let hits = script.run.leak_hit_count();
    let mut meta = queue_meta(&script);
    meta.leak_scan = Some(if hits > 0 {
        LeakScan::Hit(hits)
    } else {
        scan_result.scan()
    });
    meta.secrets_bound = Some(secrets.len() as u32);
    let (verdict, summary) = script
        .run
        .summary(meta)
        .map_err(|error| error.to_string())?;
    let mut record = render(&verdict, &summary, scan_result.count());
    if let Some(key) = &script.cache_key {
        record.push_str(&format!("cache_key {}\n", key.as_deref().unwrap_or("null")));
    }
    record_files(&tree, &script, &secrets, &verdict, &summary)?;
    // The funnel's own record is scanned before anything is printed: a
    // secret in it means the funnel failed, which is infra, never a
    // pass-through.
    if !secrets.is_empty() && secrets.found_in(record.as_bytes()) {
        let _ = fs::remove_file(dir.join("verdict.txt"));
        return Ok(redaction_failed("the verdict record holds secret bytes"));
    }
    let file = dir.join("verdict.txt");
    fs::write(&file, &record).map_err(|error| format!("{}: {error}", file.display()))?;
    match output {
        None => {
            print!("{record}");
            std::io::stdout()
                .flush()
                .map_err(|error| format!("stdout: {error}"))?;
        }
        Some((format, level)) => {
            let mut emitter =
                Emitter::new(format, level, std::io::stdout(), std::io::stderr(), secrets);
            let mut events = script.events();
            events.push(Event::verdict(VerdictRecord::from_summary(
                &verdict, &summary,
            )));
            for event in events {
                if let Err(error) = emitter.emit(event) {
                    let redaction = error
                        .get_ref()
                        .is_some_and(|inner| inner.is::<RedactionFailed>());
                    if redaction {
                        return Ok(redaction_failed("an event kept secret bytes"));
                    }
                    return Err(format!("output: {error}"));
                }
            }
            emitter
                .finish()
                .map_err(|error| format!("output: {error}"))?;
        }
    }
    Ok(verdict.exit().code())
}

/// The run facts a `queued` line declares; the rest stay default.
fn queue_meta(script: &script::Script) -> RunMeta {
    let mut meta = RunMeta::default();
    if let Some((ms, outcome)) = script.queued {
        meta.queued_ms = ms;
        meta.queue_outcome = Some(outcome);
    }
    meta
}

/// Write the record files a real run leaves, through the report crate's
/// own recorder: the trace-level `events.ndjson`, the `result.json`
/// document, and a final `run.json`. A replayed run is then diffable
/// exactly like a captured one.
fn record_files(
    tree: &RunTree,
    script: &script::Script,
    secrets: &Secrets,
    verdict: &Verdict,
    summary: &Summary,
) -> Result<(), String> {
    let mut recorder = Emitter::new(
        Format::Ndjson,
        Level::Trace,
        std::io::sink(),
        std::io::sink(),
        secrets.clone(),
    )
    .recording();
    for event in script.events() {
        recorder
            .emit(event)
            .map_err(|error| format!("the recording funnel: {error}"))?;
    }
    let recorded = recorder
        .records(Event::verdict(VerdictRecord::from_summary(
            verdict, summary,
        )))
        .map_err(|error| format!("the recording: {error}"))?;
    tree.write("events.ndjson", &recorded.events)
        .and_then(|()| tree.write("result.json", &recorded.result))
        .and_then(|()| tree.write("captures.ndjson", &recorded.captures))
        .map_err(|error| error.to_string())?;
    let run = serde_json::json!({
        "schemaVersion": 1,
        "runid": tree.id(),
        "verb": "replay",
        "exit_code": verdict.exit().code(),
        "exit_name": verdict.exit().name(),
        "retryable": verdict.retryable(),
        "verdict": verdict.precedence_reason(),
    });
    let mut bytes = serde_json::to_vec_pretty(&run).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    tree.write("run.json", &bytes)
        .map_err(|error| error.to_string())
}

fn render(verdict: &Verdict, summary: &Summary, quarantined: usize) -> String {
    let exit = verdict.exit();
    let cause = verdict.cause();
    let checks = &summary.counts.checks;
    let mut out = format!(
        "exit {} {}\ncause {} {}\nretryable {}\nreason {}\ncounts executed={} ok={} fail={} warn={} error={} not-run={}\n",
        exit.code(),
        exit.name(),
        exit.name(),
        cause.code().map_or("-", |code| code.spelling()),
        verdict.retryable(),
        verdict.precedence_reason(),
        checks.executed(),
        checks.ok(),
        checks.fail(),
        checks.warn(),
        checks.error(),
        checks.not_run(),
    );
    out.push_str(&format!(
        "purpose {} captures-executed={}\n",
        summary.purpose, summary.captures_executed
    ));
    let not_run = summary.not_run;
    let elisions = summary.elisions;
    out.push_str(&format!(
        "sites {}\nnot-run branch={} aborted-page={} bail={} unattributed={}\n\
         duration waits: {} ({} ms)\noptional misses: {}\neval uses: {} (init-script {})\n\
         matrix cells skipped: {} of {}\n",
        checks.sites(),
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
    // The capture manifest, one line per element, only where a script
    // bound a capture: its saved file, length, type and inline value.
    for entry in &summary.captures {
        out.push_str(&format!(
            "capture {} kind={} step={} seq={} rel={} sha256={} bytes={} media={} inline={} secret={}\n",
            entry.name,
            entry.kind,
            entry.step,
            entry.seq.map_or_else(|| "null".to_owned(), |seq| seq.to_string()),
            entry.rel.as_deref().unwrap_or("null"),
            entry.sha256.as_deref().unwrap_or("null"),
            entry.bytes,
            entry.media_type.as_deref().unwrap_or("null"),
            match &entry.inline {
                None => "null".to_owned(),
                Some(webprobe_report::Value::Str(text)) => text.clone(),
                Some(webprobe_report::Value::List(items)) => items
                    .iter()
                    .map(|item| match item {
                        webprobe_report::Value::Str(text) => text.clone(),
                        other => format!("{other:?}"),
                    })
                    .collect::<Vec<_>>()
                    .join(","),
                Some(other) => format!("{other:?}"),
            },
            entry.secret,
        ));
    }
    let limits: Vec<String> = summary.limits.iter().map(ToString::to_string).collect();
    if limits.is_empty() {
        out.push_str("limits none\n");
    } else {
        out.push_str(&format!("limits {}\n", limits.join("; ")));
    }
    let leak = match summary.leak_scan {
        Some(LeakScan::Hit(hits)) => format!("hit({hits})"),
        Some(LeakScan::Clean) => "clean".to_owned(),
        Some(LeakScan::NotApplicable) | Some(_) => "not-applicable".to_owned(),
        None => "-".to_owned(),
    };
    out.push_str(&format!(
        "leak scan {}\nsecrets bound {}\n",
        leak,
        summary.secrets_bound.unwrap_or(0),
    ));
    // Quarantined artifacts are withheld: their quarantine names are
    // listed, their original names and contents are not.
    if let Some(outcome) = summary.queue_outcome {
        out.push_str(&format!(
            "queue {} queued_ms={}\n",
            outcome.spelling(),
            summary.queued_ms
        ));
    }
    for index in 0..quarantined {
        out.push_str(&format!("withheld quarantined-{}\n", index + 1));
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

/// Run every script event and a verdict through the funnel at the most
/// verbose level, writing nowhere.
fn dry_funnel(script: &script::Script, secrets: &Secrets) -> Result<(), String> {
    let mut emitter = Emitter::new(
        Format::Ndjson,
        Level::Debug,
        std::io::sink(),
        std::io::sink(),
        secrets.clone(),
    );
    let (verdict, summary) = script
        .run
        .summary(queue_meta(script))
        .map_err(|error| error.to_string())?;
    let mut events = script.events();
    events.push(Event::verdict(VerdictRecord::from_summary(
        &verdict, &summary,
    )));
    for event in events {
        emitter
            .emit(event)
            .map_err(|error| format!("an event kept secret bytes: {error}"))?;
    }
    Ok(())
}

/// A fresh run tree under the caller's state home, never anywhere the
/// caller did not name, created by the report crate as the binary's is.
fn run_tree(script: &Path) -> Result<RunTree, String> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .filter(|value| !value.is_empty())
        .ok_or("XDG_STATE_HOME is not set; replay run directories have no fallback location")?;
    let stem = script
        .file_stem()
        .map_or_else(|| "script".into(), |stem| stem.to_string_lossy());
    let runs = Path::new(&state)
        .join("webprobe-report-replay")
        .join("runs");
    let tree = RunTree::create(&runs, &format!("{stem}-{}", std::process::id()))
        .map_err(|error| error.to_string())?;
    let artifacts = tree.path().join("artifacts");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&artifacts)
        .map_err(|error| format!("{}: {error}", artifacts.display()))?;
    Ok(tree)
}

/// Write every declared text artifact through the tree, each durably;
/// one that fails does not stop the rest.
fn write_artifacts(tree: &RunTree, artifacts: &[(String, String)]) -> Result<(), String> {
    let mut first = None;
    for (name, content) in artifacts {
        if let Err(error) = tree.write(&format!("artifacts/{name}"), content.as_bytes()) {
            first.get_or_insert(error.to_string());
        }
    }
    first.map_or(Ok(()), Err)
}

/// What the leak scan over the persisted artifacts found.
enum Scan {
    /// No secret was bound.
    NotApplicable,
    /// Every text artifact is free of secret bytes.
    Clean,
    /// This many artifacts held secret bytes.
    Hit { hits: u32 },
}

impl Scan {
    fn scan(&self) -> LeakScan {
        match *self {
            Scan::NotApplicable => LeakScan::NotApplicable,
            Scan::Clean => LeakScan::Clean,
            Scan::Hit { hits } => LeakScan::Hit(hits),
        }
    }

    fn count(&self) -> usize {
        match self {
            Scan::Hit { hits } => *hits as usize,
            _ => 0,
        }
    }
}

/// Scan every persisted text artifact against the bound secrets. A hit
/// is withheld: moved into the quarantine directory under a quarantine
/// name, present nowhere at its own, never printed.
fn leak_scan(dir: &Path, artifacts: &[(String, String)], secrets: &Secrets) -> Result<Scan, u8> {
    if secrets.is_empty() {
        return Ok(Scan::NotApplicable);
    }
    let mut hits = 0u32;
    for name in artifacts.iter().map(|(name, _)| name) {
        let file = dir.join("artifacts").join(name);
        if !file.is_file() {
            continue;
        }
        let bytes = fs::read(&file)
            .map_err(|error| redaction_failed(&format!("{}: {error}", file.display())))?;
        if secrets.found_in(&bytes) {
            hits += 1;
            quarantine(&file, dir, hits).map_err(|why| redaction_failed(&why))?;
        }
    }
    Ok(if hits > 0 {
        Scan::Hit { hits }
    } else {
        Scan::Clean
    })
}

fn quarantine(file: &Path, dir: &Path, index: u32) -> Result<(), String> {
    let quarantine_dir = dir.join("quarantine");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&quarantine_dir)
        .map_err(|error| format!("{}: {error}", quarantine_dir.display()))?;
    fs::rename(file, quarantine_dir.join(format!("quarantined-{index}")))
        .map_err(|error| format!("{}: {error}", file.display()))
}
