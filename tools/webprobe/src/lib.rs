//! The webprobe command line: argument parsing and verb dispatch.

mod document;
mod input;
mod interrupt;

use std::path::{Path, PathBuf};

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand};
use webprobe_plan::{ClassSource, LowerError};
use webprobe_report::{
    Code, Emitter, Event, Exit, Format, HELP_AND_VERSION, Level, Limitation, NoteKind, Refusal,
    RunTree, Secrets, Value, VerdictRecord,
};

use crate::interrupt::{Run, Shared};

// The panic boundary below needs unwinding; an abort build would leave
// the read copy and exit outside the exit table.
#[cfg(panic = "abort")]
compile_error!("webprobe must be built with panic = \"unwind\"");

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
    // The signals are blocked before anything else runs, so no later
    // thread can take one the watcher should see.
    interrupt::guard_panics();
    let shared = match interrupt::install() {
        Ok(shared) => shared,
        Err(message) => {
            eprintln!("webprobe: {message}");
            return Exit::Infra;
        }
    };
    let dispatched = std::panic::catch_unwind(|| match Cli::try_parse() {
        Ok(cli) => match cli.command {
            Command::Vet(output) => vet(output, &shared),
        },
        Err(error) => usage(&error, &shared),
    });
    // A second panic while recording the first still exits infra.
    let exit = dispatched
        .unwrap_or_else(|_| std::panic::catch_unwind(|| unwound(&shared)).unwrap_or(Exit::Infra));
    finish(&shared, exit)
}

/// After a panic in the verb: release what the run holds and record an
/// internal panic, in one locked step, as a signal would. The panic hook
/// already said where it happened.
fn unwound(shared: &Shared) -> Exit {
    let location = interrupt::panicked().unwrap_or("an unknown location");
    let said = {
        let mut run = interrupt::lock(shared);
        let mut said = interrupt::release(&mut run);
        let mut verdict = match run.verdict.take() {
            Some(decided) => amended(&decided, "internal panic", None, location),
            None => Failure::infra(format!("internal panic at {location}")).verdict_record(),
        };
        said.extend(persist(&mut run, &mut verdict));
        run.verdict = Some(verdict);
        said
    };
    for message in said {
        eprintln!("webprobe: {message}");
    }
    verdict_exit(shared)
}

/// Close the run under its lock. A signal after this changes nothing:
/// every record already names the exit the process returns. One that
/// arrived before it belongs to the watcher, which ends the process.
fn finish(shared: &Shared, exit: Exit) -> Exit {
    let mut run = interrupt::lock(shared);
    if interrupt::arrived() {
        drop(run);
        interrupt::yield_to_watcher();
    }
    run.finished = true;
    exit
}

/// Help and version requests print to stdout and succeed; every other
/// parse error is a usage error.
fn usage(error: &clap::Error, shared: &Shared) -> Exit {
    let requested = matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    );
    if !requested {
        decide_usage(shared, &error.kind().to_string());
    }
    // A closed stdout or stderr leaves nothing to report the failure to.
    let _ = error.print();
    if requested {
        HELP_AND_VERSION
    } else {
        Exit::Usage
    }
}

/// Decide usage before saying so: the message may block on a full
/// stream, and a signal meanwhile never outranks the decided code.
fn decide_usage(shared: &Shared, reason: &str) {
    let verdict = VerdictRecord::new(Exit::Usage)
        .with_reason(reason.to_owned())
        .with_field("verb", Value::str("vet"));
    interrupt::lock(shared).verdict = Some(verdict);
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

/// One verb's outcome: the verdict to emit and the events before it.
struct Vetted {
    events: Vec<Event>,
    verdict: VerdictRecord,
}

/// Run one vet. The level shapes only the terminal; the run tree gets
/// every event at trace level. The verdict is recorded before the
/// terminal is written, so a blocked terminal never hides it.
fn vet(output: Output, shared: &Shared) -> Exit {
    // Usage is judged before stdin is read and emits no event: the
    // output flags themselves may be what is wrong.
    let root = match output.root {
        Some(dir) => match dir.canonicalize() {
            Ok(dir) if dir.is_dir() => Some(dir),
            _ => {
                let message = format!("vet: --root {} is not a directory", dir.display());
                decide_usage(shared, &message);
                eprintln!("webprobe: {message}");
                return Exit::Usage;
            }
        },
        None => None,
    };
    let level = match level_flag_or_env(output.level) {
        Ok(level) => level,
        Err(message) => {
            decide_usage(shared, &message);
            eprintln!("webprobe: {message}");
            return Exit::Usage;
        }
    };
    let (events, mut said) = decide(vet_document(root, shared), shared);
    for message in said.drain(..) {
        eprintln!("webprobe: {message}");
    }

    // vet binds no secrets: no run executes, so nothing secret can
    // reach an event; the registry is empty and the funnel is inert.
    let mut emitter = Emitter::new(
        output.format,
        level,
        std::io::stdout(),
        std::io::stderr(),
        Secrets::new(),
    );
    let mut failed = Vec::new();
    // A failed terminal write never shortens the record: every event
    // already reached the tree.
    let mut delivered = true;
    for event in events {
        delivered &= emitter.emit(event).is_ok();
    }
    if !delivered {
        failed.push("an event never reached the terminal");
    }
    let verdict = interrupt::lock(shared).verdict.clone();
    if let Some(verdict) = verdict
        && emitter.emit(Event::verdict(verdict)).is_err()
    {
        failed.push("the stream failed to write");
    }
    if emitter.finish().is_err() {
        failed.push("the stream failed to close");
    }
    if failed.is_empty() {
        return verdict_exit(shared);
    }
    // The record follows the terminal: an output failure amends it
    // before it is announced, so a signal while the announcement
    // blocks finds the condition recorded.
    let detail = failed.join("; ");
    {
        let mut run = interrupt::lock(shared);
        if let Some(verdict) = run.verdict.take() {
            let mut verdict = amended(&verdict, "output", None, &detail);
            said.extend(persist(&mut run, &mut verdict));
            run.verdict = Some(verdict);
        }
    }
    eprintln!("webprobe: output: {detail}");
    for message in said {
        eprintln!("webprobe: {message}");
    }
    verdict_exit(shared)
}

/// Decide the run in one locked step, so a signal finds either nothing
/// decided or everything recorded. Returns the terminal's events and
/// the messages for stderr.
fn decide(outcome: Result<Vetted, Failure>, shared: &Shared) -> (Vec<Event>, Vec<String>) {
    let mut run = interrupt::lock(shared);
    let mut said = Vec::new();
    if let Some(copy) = run.read_copy.take()
        && let Err(error) = input::remove_read_copy(&copy)
    {
        said.push(error.message);
    }
    let (mut verdict, events) = match outcome {
        Ok(vetted) => (vetted.verdict, vetted.events),
        Err(failure) => {
            said.push(failure.message.clone());
            (failure.verdict_record(), Vec::new())
        }
    };
    if let Some(recorder) = run.recorder.as_mut() {
        for event in &events {
            // The recorder's terminal discards; only redaction can fail,
            // and vet binds no secret.
            let _ = recorder.emit(event.clone());
        }
    }
    said.extend(persist(&mut run, &mut verdict));
    run.verdict = Some(verdict);
    (events, said)
}

/// The decided verdict's exit; a run that decided none is infra.
fn verdict_exit(shared: &Shared) -> Exit {
    interrupt::lock(shared)
        .verdict
        .as_ref()
        .map_or(Exit::Infra, VerdictRecord::exit)
}

/// Write the run tree's record files against the verdict. A failed
/// write removes every record file (none may claim an exit the run did
/// not return), amends the verdict and retries once, naming in
/// `run.json` what did not land. Returns what to tell the caller; it
/// writes nothing to the terminal, so the run lock is never held
/// across a write that can block.
pub(crate) fn persist(run: &mut Run, verdict: &mut VerdictRecord) -> Vec<String> {
    let Run {
        tree: Some(tree),
        provenance: Some(provenance),
        recorder: Some(recorder),
        limits,
        ..
    } = run
    else {
        return Vec::new();
    };
    let mut write_all = |verdict: &VerdictRecord, keep_going: bool| -> Result<(), String> {
        let rendered = recorder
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
        let record = provenance.final_record(verdict.exit(), verdict.reason(), limits, &absent);
        let mut bytes = serde_json::to_vec_pretty(&record).map_err(|error| error.to_string())?;
        bytes.push(b'\n');
        if let Err(error) = tree.write("run.json", &bytes) {
            first.get_or_insert(error.to_string());
        }
        first.map_or(Ok(()), Err)
    };
    let Err(detail) = write_all(verdict, false) else {
        return Vec::new();
    };
    for name in RUN_RECORDS {
        // A file that cannot be removed is reported by the absent list
        // of the retry or by the exit, never silently kept.
        let _ = tree.remove(name);
    }
    let mut said = vec![format!("persistence-failed: {detail}")];
    *verdict = amended(
        verdict,
        "persistence-failed",
        Some(Code::PersistenceFailed),
        &detail,
    );
    if let Err(detail) = write_all(verdict, true) {
        said.push(format!("persistence-failed: {detail}"));
    }
    said
}

/// The verdict an infrastructure condition leaves: infra outranks
/// everything below it, and a higher-ranked verdict keeps its exit but
/// names the condition.
fn amended(
    verdict: &VerdictRecord,
    label: &str,
    code: Option<Code>,
    detail: &str,
) -> VerdictRecord {
    let exit = worse(verdict.exit(), Exit::Infra);
    let reason = if exit != verdict.exit() {
        format!("{label}: {detail}")
    } else if exit == Exit::Infra {
        format!("{}; also {label}: {detail}", verdict.reason())
    } else {
        format!("{}; infra {label} outranked", verdict.reason())
    };
    rebuilt(verdict, exit, reason, code)
}

/// `from` with another exit and reason, keeping its fields and lines. A
/// changed exit drops the old `code` field; `code` names the new one.
pub(crate) fn rebuilt(
    from: &VerdictRecord,
    exit: Exit,
    reason: String,
    code: Option<Code>,
) -> VerdictRecord {
    let recoded = exit != from.exit();
    let mut record = VerdictRecord::new(exit).with_reason(reason);
    for (name, value) in from.fields() {
        if !(recoded && name == "code") {
            record = record.with_field(name.clone(), value.clone());
        }
    }
    if recoded && let Some(code) = code {
        record = record.with_field("code", Value::str(code.spelling()));
    }
    for line in from.lines() {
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

/// Record a failure as the run's verdict while the lock is held: a
/// failing locked step records itself before the lock is released.
/// Failures outside a locked step are recorded by [`decide`].
fn observed(run: &mut Run, failure: Failure) -> Failure {
    if run.verdict.is_none() {
        run.verdict = Some(failure.verdict_record());
    }
    failure
}

/// Take the document in and read it. Nothing reads the document before
/// `input.kdl` is persisted and verified. Every change a signal must
/// see happens under the run lock; the reading itself does not hold
/// it.
fn vet_document(root: Option<PathBuf>, shared: &Shared) -> Result<Vetted, Failure> {
    let bytes = input::read_stdin()?;
    // Minted outside the run lock: the fence wait is bounded but must
    // never delay the signal watcher.
    let id = input::mint_id()?;
    let (tree, digest) = {
        let mut run = interrupt::lock(shared);
        let tree = input::create_tree(&id).map_err(|f| observed(&mut run, f))?;
        // The record exists from the moment the tree does, so a failure
        // persisting the input still leaves a run.json naming it.
        run.tree = Some(tree.clone());
        run.provenance = Some(input::Provenance::open(tree.id(), "vet"));
        run.recorder = Some(interrupt::recorder());
        let staged = input::persist_input(&tree, &bytes).and_then(|digest| {
            if let Some(provenance) = run.provenance.as_mut() {
                provenance.set_input(&tree, bytes.len(), &digest);
                write_record(&tree, provenance)?;
            }
            Ok(digest)
        });
        let digest = staged.map_err(|f| observed(&mut run, f))?;
        (tree, digest)
    };
    let runid = tree.id().to_owned();

    // Invalid UTF-8 has no header to scan; the reader reports it.
    let text = std::str::from_utf8(&bytes).unwrap_or_default();
    let (root, source) = input::document_root(root, text)?;
    let copy = {
        let mut run = interrupt::lock(shared);
        let staged = input::read_copy(&root, &tree, &bytes, &mut run.read_copy).and_then(|copy| {
            if let Some(provenance) = run.provenance.as_mut() {
                provenance.set_root(&root, source.name(), &copy, &digest);
                write_record(&tree, provenance)?;
            }
            Ok(copy)
        });
        staged.map_err(|f| observed(&mut run, f))?
    };

    let read = document::read(&copy, runid.as_str(), shared);
    // The reading holds its documents' text, so the copy is not needed
    // to lower it.
    {
        let mut run = interrupt::lock(shared);
        if let Some(path) = run.read_copy.take() {
            input::remove_read_copy(&path).map_err(|f| observed(&mut run, f))?;
        }
    }
    let reading = read?;
    let shown = copy;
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
            verdict: refused(count, runid, &interrupt::lock(shared).limits),
        });
    }
    match webprobe_plan::lower(&reading, &root) {
        Ok(plan) => {
            let (source, class) = match plan.class_source() {
                ClassSource::Declared => ("declared", plan.class().name().to_owned()),
                _ => ("default", plan.class().name().to_owned()),
            };
            if let Some(provenance) = interrupt::lock(shared).provenance.as_mut() {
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
            if refusals
                .iter()
                .any(|refusal| refusal.code.spelling() == "secret-literal")
            {
                // The input persists the literal verbatim by design; say
                // so beside the refusals, once per run.
                interrupt::lock(shared)
                    .limits
                    .push(Limitation::SecretLiteralRefused);
            }
            for refusal in &refusals {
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
                verdict: refused(count, runid, &interrupt::lock(shared).limits),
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
fn refused(count: usize, runid: String, limits: &[Limitation]) -> VerdictRecord {
    let plural = if count == 1 { "refusal" } else { "refusals" };
    let mut record = VerdictRecord::new(Exit::Invalid)
        .with_reason(format!("{count} {plural}"))
        .with_field("verb", Value::str("vet"))
        .with_field("runid", Value::str(runid))
        .with_field("refusals", Value::int(count as i64));
    for limit in limits {
        record = record.with_line(limit.to_string());
    }
    record
}
