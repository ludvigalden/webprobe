//! The webprobe command line: argument parsing and verb dispatch.

mod document;
mod input;

use std::path::{Path, PathBuf};

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand};
use webprobe_plan::{ClassSource, LowerError};
use webprobe_report::{
    Code, Emitter, Event, Exit, Format, HELP_AND_VERSION, Level, Limitation, NoteKind, Refusal,
    RunTree, Secrets, Value, VerdictRecord,
};

/// The environment default below `--level`. The command line adds no
/// other environment input, and this one can change only which events
/// print, never the verdict.
const LEVEL_ENV: &str = "WEBPROBE_LEVEL";

/// The files every run tree declares: each is present or the run is not
/// green.
const RUN_RECORDS: [&str; 3] = ["events.ndjson", "result.json", "run.json"];

/// A verb that stopped short: the exit it maps to, the named code when
/// one exists, and what to tell the caller.
pub(crate) struct Failure {
    exit: Exit,
    code: Option<Code>,
    message: String,
}

impl Failure {
    pub(crate) fn infra(message: String) -> Self {
        Self {
            exit: Exit::Infra,
            code: None,
            message,
        }
    }

    /// An infrastructure failure with a name from the code table; the
    /// name rides the message and the verdict record.
    pub(crate) fn coded(code: Code, detail: String) -> Self {
        Self {
            exit: code.class(),
            code: Some(code),
            message: format!("{}: {detail}", code.spelling()),
        }
    }

    pub(crate) fn invalid(message: String) -> Self {
        Self {
            exit: Exit::Invalid,
            code: None,
            message,
        }
    }

    /// The verdict record for this failure.
    pub(crate) fn verdict_record(&self) -> VerdictRecord {
        let mut record = VerdictRecord::new(self.exit)
            .with_reason(self.message.clone())
            .with_field("verb", Value::str("vet"));
        if let Some(code) = self.code {
            record = record.with_field("code", Value::str(code.spelling()));
        }
        record
    }
}

#[derive(Parser)]
#[command(
    name = "webprobe",
    version,
    about = "Run a KDL probe document against a leased browser"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate the document on stdin without leasing a browser
    Vet(Output),
}

/// The output flags. `vet` takes them today; `run` takes the same
/// shape, so the struct is shared.
#[derive(Args)]
struct Output {
    /// The directory the document's imports and host paths resolve
    /// under; overrides the header's `root`
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
    /// The output encoding
    #[arg(long, value_parser = format_of, default_value = Format::DEFAULT.spelling())]
    format: Format,
    /// The verbosity level; defaults to `WEBPROBE_LEVEL`, then `steps`
    #[arg(long, value_parser = level_of)]
    level: Option<Level>,
}

fn format_of(word: &str) -> Result<Format, String> {
    Format::from_spelling(word)
        .ok_or_else(|| format!("invalid value `{word}`: expected one of text, ndjson, json"))
}

fn level_of(word: &str) -> Result<Level, String> {
    Level::from_spelling(word).ok_or_else(|| {
        format!("invalid value `{word}`: expected one of quiet, steps, trace, debug")
    })
}

/// Parse the process arguments and dispatch the verb.
pub fn run() -> Exit {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => return usage(&error),
    };
    match cli.command {
        Command::Vet(output) => vet(output),
    }
}

/// Help and version requests print to stdout and succeed; every other
/// parse error is a usage error.
fn usage(error: &clap::Error) -> Exit {
    let requested = matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    );
    // A closed stdout or stderr leaves nothing to report the failure to.
    let _ = error.print();
    if requested {
        HELP_AND_VERSION
    } else {
        Exit::Usage
    }
}

/// The level a verb reports at: the flag, else the environment
/// default, else `steps`. An unusable environment value is usage,
/// never a silent fallback. When the flag is given the environment is
/// not read at all.
fn level_flag_or_env(flag: Option<Level>) -> Result<Level, String> {
    if let Some(level) = flag {
        return Ok(level);
    }
    match std::env::var(LEVEL_ENV) {
        Err(std::env::VarError::NotPresent) => Ok(Level::DEFAULT),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "{LEVEL_ENV} is not valid Unicode: expected one of quiet, steps, trace, debug"
        )),
        Ok(value) => level_of(&value).map_err(|why| format!("{LEVEL_ENV}: {why}")),
    }
}

/// The run tree and its record, when the run got far enough to have
/// them.
struct VetState {
    tree: Option<RunTree>,
    provenance: Option<input::Provenance>,
    limits: Vec<Limitation>,
}

impl VetState {
    fn new() -> Self {
        Self {
            tree: None,
            provenance: None,
            limits: Vec::new(),
        }
    }
}

/// One verb's outcome: the verdict to emit and the events before it.
struct Vetted {
    events: Vec<Event>,
    verdict: VerdictRecord,
}

/// Run one vet. The verdict is level-independent; the level only
/// shapes what the caller's terminal sees. The run tree, when one was
/// created, receives the same events at trace level whatever the
/// caller's format and level say.
fn vet(output: Output) -> Exit {
    // Usage is judged before stdin is read and emits no event: the
    // output flags themselves may be what is wrong.
    let root = match output.root {
        Some(dir) => match dir.canonicalize() {
            Ok(dir) if dir.is_dir() => Some(dir),
            _ => {
                eprintln!("webprobe: vet: --root {} is not a directory", dir.display());
                return Exit::Usage;
            }
        },
        None => None,
    };
    let level = match level_flag_or_env(output.level) {
        Ok(level) => level,
        Err(message) => {
            eprintln!("webprobe: {message}");
            return Exit::Usage;
        }
    };
    // vet binds no secrets: no run executes, so nothing secret can
    // reach an event; the registry is empty and the funnel is inert.
    let mut emitter = Emitter::new(
        output.format,
        level,
        std::io::stdout(),
        std::io::stderr(),
        Secrets::new(),
    );
    let mut state = VetState::new();
    let (mut verdict, events) = match vet_document(root, &mut state) {
        Ok(vetted) => (vetted.verdict, vetted.events),
        Err(failure) => {
            eprintln!("webprobe: {}", failure.message);
            (failure.verdict_record(), Vec::new())
        }
    };
    if state.tree.is_some() {
        emitter = emitter.recording();
    }
    // A failed terminal write never shortens the record: every event
    // reaches the tree even when the caller's stdout closed.
    let mut delivered = true;
    for event in events {
        if emitter.emit(event).is_err() {
            delivered = false;
        }
    }
    persist(&state, &mut emitter, &mut verdict);
    let mut exit = verdict.exit();
    if emitter.emit(Event::verdict(verdict)).is_err() {
        eprintln!("webprobe: output: the stream failed to write");
        exit = worse(exit, Exit::Infra);
    }
    if emitter.finish().is_err() {
        eprintln!("webprobe: output: the stream failed to close");
        exit = worse(exit, Exit::Infra);
    }
    if !delivered {
        eprintln!("webprobe: output: an event never reached the terminal");
        exit = worse(exit, Exit::Infra);
    }
    exit
}

/// Write the run tree's record files against the verdict. A failed
/// write removes every record file (none may claim an exit the run did
/// not return), amends the verdict and retries once, naming in
/// `run.json` what did not land.
fn persist(
    state: &VetState,
    emitter: &mut Emitter<std::io::Stdout, std::io::Stderr>,
    verdict: &mut VerdictRecord,
) {
    let (Some(tree), Some(provenance)) = (state.tree.as_ref(), state.provenance.as_ref()) else {
        return;
    };
    let write_all = |verdict: &VerdictRecord,
                     emitter: &mut Emitter<std::io::Stdout, std::io::Stderr>,
                     keep_going: bool|
     -> Result<(), String> {
        let rendered = emitter
            .records(Event::verdict(verdict.clone()))
            .map_err(|error| error.to_string())?;
        let mut first = None;
        for (name, bytes) in [
            ("events.ndjson", &rendered.events),
            ("result.json", &rendered.result),
        ] {
            if let Err(error) = tree.write(name, bytes) {
                first.get_or_insert(error.to_string());
                if !keep_going {
                    return Err(first.unwrap_or_default());
                }
            }
        }
        let absent = tree.absent(&RUN_RECORDS[..2]);
        let record =
            provenance.final_record(verdict.exit(), verdict.reason(), &state.limits, &absent);
        let mut bytes = serde_json::to_vec_pretty(&record).map_err(|error| error.to_string())?;
        bytes.push(b'\n');
        if let Err(error) = tree.write("run.json", &bytes) {
            first.get_or_insert(error.to_string());
        }
        first.map_or(Ok(()), Err)
    };
    let Err(detail) = write_all(verdict, emitter, false) else {
        return;
    };
    for name in RUN_RECORDS {
        // A file that cannot be removed is reported by the absent list
        // of the retry or by the exit, never silently kept.
        let _ = tree.remove(name);
    }
    eprintln!("webprobe: persistence-failed: {detail}");
    *verdict = amended(verdict, &detail);
    if let Err(detail) = write_all(verdict, emitter, true) {
        eprintln!("webprobe: persistence-failed: {detail}");
    }
}

/// The verdict a persistence failure leaves: infra outranks everything
/// except a refusal, which keeps its exit but names the failure.
fn amended(verdict: &VerdictRecord, detail: &str) -> VerdictRecord {
    let exit = worse(verdict.exit(), Exit::Infra);
    let reason = if exit != verdict.exit() {
        format!("persistence-failed: {detail}")
    } else if exit == Exit::Infra {
        format!("{}; also persistence-failed: {detail}", verdict.reason())
    } else {
        format!("{}; infra persistence-failed outranked", verdict.reason())
    };
    let mut record = VerdictRecord::new(exit).with_reason(reason);
    let recoded = exit != verdict.exit();
    for (name, value) in verdict.fields() {
        if !(recoded && name == "code") {
            record = record.with_field(name.clone(), value.clone());
        }
    }
    if recoded {
        record = record.with_field("code", Value::str(Code::PersistenceFailed.spelling()));
    }
    for line in verdict.lines() {
        record = record.with_line(line.clone());
    }
    record
}

/// The code that outranks, by precedence position.
fn worse(left: Exit, right: Exit) -> Exit {
    if left.rank() <= right.rank() {
        left
    } else {
        right
    }
}

/// Take the document in and read it. Nothing reads the document before
/// `input.kdl` is persisted and verified.
fn vet_document(root: Option<PathBuf>, state: &mut VetState) -> Result<Vetted, Failure> {
    let bytes = input::read_stdin()?;
    let tree = input::create_tree("vet")?;
    // The record exists from the moment the tree does, so a failure
    // persisting the input still leaves a run.json naming it.
    state.tree = Some(tree.clone());
    state.provenance = Some(input::Provenance::open(tree.id(), "vet"));
    let digest = input::persist_input(&tree, &bytes)?;
    if let Some(provenance) = state.provenance.as_mut() {
        provenance.set_input(&tree, bytes.len(), &digest);
        write_record(&tree, provenance)?;
    }
    let runid = tree.id().to_owned();

    // Invalid UTF-8 has no header to scan; the reader reports it.
    let text = std::str::from_utf8(&bytes).unwrap_or_default();
    let (root, source) = input::document_root(root, text)?;
    let copy = input::ReadCopy::create(&root, &tree, &bytes)?;
    if let Some(provenance) = state.provenance.as_mut() {
        provenance.set_root(&root, source.name(), copy.path(), &digest);
        write_record(&tree, provenance)?;
    }

    let read = document::read(copy.path(), runid.as_str());
    let shown = copy.path().to_path_buf();
    // The reading holds its documents' text, so the copy is not needed
    // to lower it.
    copy.remove()?;
    let reading = read?;
    let display = |path: &str| {
        if Path::new(path) == shown {
            "<stdin>".to_owned()
        } else {
            path.to_owned()
        }
    };
    if reading.failed() {
        let mut events = Vec::new();
        for diagnostic in reading.diagnostics() {
            let source = diagnostic
                .source_path
                .as_deref()
                .map_or_else(|| "<stdin>".to_owned(), display);
            events.push(Event::refusal(Refusal::new(
                source,
                diagnostic.line.unwrap_or(0),
                diagnostic.col.unwrap_or(0),
                diagnostic.code.as_str(),
                diagnostic
                    .message
                    .as_deref()
                    .unwrap_or("")
                    .replace(&*shown.to_string_lossy(), "<stdin>"),
            )));
        }
        let count = events.len();
        return Ok(Vetted {
            events,
            verdict: refused(count, runid, state),
        });
    }
    match webprobe_plan::lower(&reading, &root) {
        Ok(plan) => {
            let (source, class) = match plan.class_source() {
                ClassSource::Declared => ("declared", plan.class().name().to_owned()),
                _ => ("default", plan.class().name().to_owned()),
            };
            if let Some(provenance) = state.provenance.as_mut() {
                provenance.set_class(&class, source);
            }
            let events = vec![Event::note(NoteKind::Class, format!("{class} ({source})"))];
            let verdict = VerdictRecord::new(Exit::Pass)
                .with_reason(format!(
                    "accepted: {} check sites, {} imports, wait cap {} ms",
                    plan.check_sites(),
                    plan.imports(),
                    plan.wait_cap_ms()
                ))
                .with_field("verb", Value::str("vet"))
                .with_field("runid", Value::str(runid.clone()))
                .with_field("class", Value::str(class))
                .with_field("class_source", Value::str(source))
                .with_field("check_sites", Value::int(plan.check_sites() as i64))
                .with_field("imports", Value::int(plan.imports() as i64))
                .with_field("wait_cap_ms", Value::int(plan.wait_cap_ms() as i64));
            Ok(Vetted { events, verdict })
        }
        Err(LowerError::Refused(refusals)) => {
            let mut events = Vec::new();
            for refusal in &refusals {
                if refusal.code.spelling() == "secret-literal"
                    && !state
                        .limits
                        .iter()
                        .any(|limit| matches!(limit, Limitation::SecretLiteralRefused))
                {
                    // The input persists the literal verbatim by design;
                    // say so beside the refusal, once per run.
                    state.limits.push(Limitation::SecretLiteralRefused);
                }
                let site = &refusal.site;
                events.push(Event::refusal(Refusal::new(
                    display(&site.path),
                    site.line,
                    site.column,
                    refusal.code.spelling(),
                    refusal
                        .message
                        .replace(&*shown.to_string_lossy(), "<stdin>"),
                )));
            }
            let count = events.len();
            Ok(Vetted {
                events,
                verdict: refused(count, runid, state),
            })
        }
        Err(LowerError::Inconsistent(why)) => Err(Failure::infra(format!("vet: {why}"))),
        Err(_) => Err(Failure::infra("vet: lowering failed".to_owned())),
    }
}

/// The interim run record, written as far as the run got.
fn write_record(tree: &RunTree, provenance: &input::Provenance) -> Result<(), Failure> {
    let bytes = match serde_json::to_vec_pretty(provenance.record()) {
        Ok(mut bytes) => {
            bytes.push(b'\n');
            bytes
        }
        Err(error) => return Err(Failure::infra(format!("run record: {error}"))),
    };
    tree.write("run.json", &bytes)
        .map_err(|error| Failure::coded(Code::PersistenceFailed, error.to_string()))
}

/// The verdict for a refused document: the count is the reason. A
/// refused document with secret literals declares that the input
/// persists them verbatim.
fn refused(count: usize, runid: String, state: &VetState) -> VerdictRecord {
    let plural = if count == 1 { "refusal" } else { "refusals" };
    let mut record = VerdictRecord::new(Exit::Invalid)
        .with_reason(format!("{count} {plural}"))
        .with_field("verb", Value::str("vet"))
        .with_field("runid", Value::str(runid))
        .with_field("refusals", Value::int(count as i64));
    for limit in &state.limits {
        record = record.with_line(limit.to_string());
    }
    record
}
