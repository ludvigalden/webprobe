//! Lets relmap run webprobe documents as test cases: `records` turns
//! one `webprobe run --format ndjson` stream into relmap's case
//! records, and `ready` answers whether a class's browser is installed.
//! One document is one case; webprobe judges it and this tool only
//! restates the judgement.

mod ready;
mod records;

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::builder::NonEmptyStringValueParser;
use clap::error::ErrorKind;
use clap::{Parser, Subcommand, ValueEnum};

/// The name diagnostics are prefixed with.
const NAME: &str = "webprobe-relmap-adapter";

/// Command-line misuse, as webprobe's own exit table numbers it.
const USAGE: u8 = 6;

#[derive(Parser)]
#[command(
    name = "webprobe-relmap-adapter",
    version,
    about = "Report webprobe runs to relmap as test case records"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read one `webprobe run --format ndjson` stream on stdin and
    /// write its case record and the closing `end` record as JSON
    /// lines; a stream that cannot be read as one run exits 2 and
    /// writes no record
    Records {
        /// The case id to report the document under; webprobe names
        /// the document in no record
        #[arg(long, value_name = "ID", value_parser = NonEmptyStringValueParser::new())]
        case: String,
        /// The exit status of the `webprobe run` that wrote the
        /// stream; a verdict that names another code is refused, and
        /// 130 or 143 writes no case record
        #[arg(long, value_name = "CODE")]
        exit: Option<u8>,
    },
    /// Run `webprobe doctor --format json` and exit 0 only when the
    /// class's managed browser, or the override given in its place,
    /// checks ok; 1 when it does not, 4 when doctor gave no answer
    Ready {
        /// The browser class the documents run on
        #[arg(long, value_enum)]
        class: Class,
        /// The webprobe to ask instead of `WEBPROBE_BINARY_PATH`, then
        /// `webprobe` on PATH
        #[arg(long, value_name = "PATH")]
        webprobe: Option<PathBuf>,
    },
}

/// A browser class, as a document's `class` header spells it.
#[derive(Clone, Copy, ValueEnum)]
enum Class {
    Full,
    Light,
}

/// A failure: the exit code and the diagnostic for stderr.
struct Failure {
    exit: u8,
    message: String,
}

impl Failure {
    fn new(exit: u8, message: impl Into<String>) -> Self {
        Self {
            exit,
            message: message.into(),
        }
    }
}

/// Parse the arguments, run the subcommand and return its exit code.
pub fn run() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let requested = matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            );
            // A closed stdout or stderr leaves nothing to report to.
            let _ = error.print();
            return ExitCode::from(if requested { 0 } else { USAGE });
        }
    };
    let done = match cli.command {
        Command::Records { case, exit } => records_command(&case, exit),
        Command::Ready { class, webprobe } => ready::ready(class, webprobe),
    };
    match done {
        Ok(output) => {
            let mut stdout = std::io::stdout().lock();
            match stdout.write_all(&output).and_then(|()| stdout.flush()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => fail(&Failure::new(records::REFUSED, format!("stdout: {error}"))),
            }
        }
        Err(failure) => fail(&failure),
    }
}

/// The whole stream is read before a record is written, so a refused
/// stream leaves stdout empty.
fn records_command(case: &str, exit: Option<u8>) -> Result<Vec<u8>, Failure> {
    let mut stream = Vec::new();
    std::io::stdin()
        .lock()
        .read_to_end(&mut stream)
        .map_err(|error| Failure::new(records::REFUSED, format!("stdin: {error}")))?;
    records::records(case, exit, &stream)
}

fn fail(failure: &Failure) -> ExitCode {
    eprintln!("{NAME}: {}", failure.message);
    ExitCode::from(failure.exit)
}
