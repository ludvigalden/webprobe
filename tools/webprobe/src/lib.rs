//! The webprobe command line: argument parsing and verb dispatch.

mod document;
mod input;

use std::path::PathBuf;
use std::process;

use clap::error::ErrorKind;
use clap::{Parser, Subcommand};

/// The process exit codes this build can produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Exit {
    /// Help or version was printed.
    Success,
    /// The document was refused before any browser was requested.
    Invalid,
    /// The input could not be taken in, persisted, or read, or the
    /// verb cannot finish in this build.
    Infrastructure,
    /// The command line was malformed; stdin was not read.
    Usage,
}

impl From<Exit> for process::ExitCode {
    fn from(exit: Exit) -> Self {
        match exit {
            Exit::Success => Self::SUCCESS,
            Exit::Invalid => Self::from(2),
            Exit::Infrastructure => Self::from(4),
            Exit::Usage => Self::from(6),
        }
    }
}

/// A verb that stopped short: the exit it maps to and what to tell the
/// caller.
pub(crate) struct Failure {
    exit: Exit,
    message: String,
}

impl Failure {
    pub(crate) fn infra(message: String) -> Self {
        Self {
            exit: Exit::Infrastructure,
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
    Vet {
        /// The directory the document's imports and host paths resolve
        /// under; overrides the header's `root`
        #[arg(long, value_name = "DIR")]
        root: Option<PathBuf>,
    },
}

/// Parse the process arguments and dispatch the verb.
pub fn run() -> Exit {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => return usage(&error),
    };
    let outcome = match cli.command {
        Command::Vet { root } => vet(root),
    };
    match outcome {
        Ok(exit) => exit,
        Err(failure) => {
            eprintln!("webprobe: {}", failure.message);
            failure.exit
        }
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
        Exit::Success
    } else {
        Exit::Usage
    }
}

/// Take the document in and read it. Nothing reads the document before
/// `input.kdl` is persisted and verified.
fn vet(root: Option<PathBuf>) -> Result<Exit, Failure> {
    let root = match root {
        Some(dir) => match dir.canonicalize() {
            Ok(dir) if dir.is_dir() => Some(dir),
            _ => {
                eprintln!("webprobe: vet: --root {} is not a directory", dir.display());
                return Ok(Exit::Usage);
            }
        },
        None => None,
    };
    let bytes = input::read_stdin()?;
    let run = input::RunDir::create("vet")?;
    let digest = run.persist_input(&bytes)?;
    let record = input::input_record(&run, bytes.len(), &digest);
    run.record(&record)?;

    // Invalid UTF-8 has no header to scan; the reader reports it.
    let text = std::str::from_utf8(&bytes).unwrap_or_default();
    let (root, source) = input::document_root(root, text)?;
    let copy = input::ReadCopy::create(&root, &run, &bytes)?;
    run.record(&input::rooted_record(record, &root, source, &copy, &digest))?;

    let read = document::read(copy.path(), run.id());
    let shown = copy.path().to_path_buf();
    copy.remove()?;
    let outcome = read?;
    for record in &outcome.diagnostics {
        let path = record.source_path.as_deref().map(PathBuf::from);
        let path = match path {
            Some(path) if path == shown => "<stdin>".to_owned(),
            Some(path) => path.display().to_string(),
            None => "<stdin>".to_owned(),
        };
        let line = record.line.unwrap_or(0);
        let col = record.col.unwrap_or(0);
        let message = record
            .message
            .as_deref()
            .unwrap_or("")
            .replace(&*shown.to_string_lossy(), "<stdin>");
        eprintln!("{path}:{line}:{col}: {} {message}", record.code);
    }
    if outcome.failed {
        return Ok(Exit::Invalid);
    }
    Err(Failure::infra(
        "vet: the document reads cleanly, but plan checks are not available in this build"
            .to_owned(),
    ))
}
