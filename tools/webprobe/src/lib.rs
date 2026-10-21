//! The webprobe command line: argument parsing and verb dispatch.

use std::process;

use clap::error::ErrorKind;
use clap::{Parser, Subcommand};

/// The process exit codes this build can produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Exit {
    /// Help or version was printed.
    Success,
    /// The verb cannot run in this build.
    Infrastructure,
    /// The command line was malformed; stdin was not read.
    Usage,
}

impl From<Exit> for process::ExitCode {
    fn from(exit: Exit) -> Self {
        match exit {
            Exit::Success => Self::SUCCESS,
            Exit::Infrastructure => Self::from(4),
            Exit::Usage => Self::from(6),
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
    Vet,
}

/// Parse the process arguments and dispatch the verb.
pub fn run() -> Exit {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => return usage(&error),
    };
    match cli.command {
        Command::Vet => unavailable("vet"),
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

/// A verb that parses but is not built yet fails closed rather than
/// passing vacuously.
fn unavailable(verb: &str) -> Exit {
    eprintln!("webprobe: {verb}: not available in this build");
    Exit::Infrastructure
}
