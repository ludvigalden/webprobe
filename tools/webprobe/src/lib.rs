//! The webprobe command line: argument parsing and verb dispatch.

mod document;
mod input;

use std::path::{Path, PathBuf};

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand};
use webprobe_plan::{ClassSource, LowerError};
use webprobe_report::{
    Emitter, Event, Exit, Format, HELP_AND_VERSION, Level, NoteKind, Refusal, Secrets, Value,
    VerdictRecord,
};

/// The environment default below `--level`. The command line adds no
/// other environment input, and this one can change only which events
/// print, never the verdict.
const LEVEL_ENV: &str = "WEBPROBE_LEVEL";

/// A verb that stopped short: the exit it maps to and what to tell the
/// caller.
pub(crate) struct Failure {
    exit: Exit,
    message: String,
}

impl Failure {
    pub(crate) fn infra(message: String) -> Self {
        Self {
            exit: Exit::Infra,
            message,
        }
    }

    pub(crate) fn invalid(message: String) -> Self {
        Self {
            exit: Exit::Invalid,
            message,
        }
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

/// One verb's outcome: the verdict to emit and the events before it.
struct Vetted {
    events: Vec<Event>,
    verdict: VerdictRecord,
}

/// Run one vet. The verdict is level-independent; the level only
/// shapes what the caller's terminal sees.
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
    let decided = match vet_document(root) {
        Ok(vetted) => {
            let exit = vetted.verdict.exit();
            let mut delivered = Ok(());
            for event in vetted.events {
                if delivered.is_ok() {
                    delivered = emitter.emit(event);
                }
            }
            if delivered.is_ok() {
                delivered = emitter.emit(Event::verdict(vetted.verdict));
            }
            (exit, delivered)
        }
        Err(failure) => {
            eprintln!("webprobe: {}", failure.message);
            let record = VerdictRecord::new(failure.exit)
                .with_reason(failure.message.clone())
                .with_field("verb", Value::str("vet"));
            let delivered = emitter.emit(Event::verdict(record));
            (failure.exit, delivered)
        }
    };
    let exit = match decided {
        (exit, Ok(())) => exit,
        (exit, Err(error)) => {
            eprintln!("webprobe: output: {error}");
            worse(exit, Exit::Infra)
        }
    };
    match emitter.finish() {
        Ok(()) => exit,
        Err(error) => {
            eprintln!("webprobe: output: {error}");
            // Undelivered output is an infrastructure failure, ranked by
            // precedence: it overrides a pass, never a refusal.
            worse(exit, Exit::Infra)
        }
    }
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
fn vet_document(root: Option<PathBuf>) -> Result<Vetted, Failure> {
    let bytes = input::read_stdin()?;
    let run = input::RunDir::create("vet")?;
    let digest = run.persist_input(&bytes)?;
    let record = input::input_record(&run, bytes.len(), &digest);
    run.record(&record)?;
    let runid = run.id().to_owned();

    // Invalid UTF-8 has no header to scan; the reader reports it.
    let text = std::str::from_utf8(&bytes).unwrap_or_default();
    let (root, source) = input::document_root(root, text)?;
    let copy = input::ReadCopy::create(&root, &run, &bytes)?;
    run.record(&input::rooted_record(record, &root, source, &copy, &digest))?;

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
            verdict: refused(count, runid),
        });
    }
    match webprobe_plan::lower(&reading, &root) {
        Ok(plan) => {
            let (source, class) = match plan.class_source() {
                ClassSource::Declared => ("declared", plan.class().name().to_owned()),
                _ => ("default", plan.class().name().to_owned()),
            };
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
                verdict: refused(count, runid),
            })
        }
        Err(LowerError::Inconsistent(why)) => Err(Failure::infra(format!("vet: {why}"))),
        Err(_) => Err(Failure::infra("vet: lowering failed".to_owned())),
    }
}

/// The verdict for a refused document: the count is the reason.
fn refused(count: usize, runid: String) -> VerdictRecord {
    let plural = if count == 1 { "refusal" } else { "refusals" };
    VerdictRecord::new(Exit::Invalid)
        .with_reason(format!("{count} {plural}"))
        .with_field("verb", Value::str("vet"))
        .with_field("runid", Value::str(runid))
        .with_field("refusals", Value::int(count as i64))
}
