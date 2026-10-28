//! Repository maintenance tasks. Each task is run deliberately; none is
//! wired into a hook.

mod lockcheck;
mod manifest;
mod regen;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "xtask", about = "webprobe repository maintenance tasks")]
struct Cli {
    #[command(subcommand)]
    task: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Regenerate the document reader crate from the schema
    Regen {
        /// Compare against the committed crate instead of writing; any
        /// difference fails
        #[arg(long)]
        check: bool,
    },
    /// Check that Cargo.lock admits only the pinned kdlith git source,
    /// no path dependency outside the workspace, and no forbidden
    /// dependency
    Lockcheck,
    /// Build the browser manifest from upstream, computing and
    /// cross-checking every sha256; with --check, validate its form
    /// offline instead
    Manifest {
        /// Validate the manifest's form offline; nothing is downloaded
        #[arg(long)]
        check: bool,
        /// The manifest to check instead of the committed one
        #[arg(long, value_name = "PATH", requires = "check")]
        file: Option<PathBuf>,
    },
}

/// Parse the task and run it.
pub fn run() -> ExitCode {
    let root = workspace_root();
    let outcome = match Cli::parse().task {
        Task::Regen { check } => regen::run(&root, check),
        Task::Lockcheck => lockcheck::run(&root),
        Task::Manifest { check: true, file } => {
            manifest::check(&file.unwrap_or_else(|| root.join(manifest::MANIFEST)))
        }
        Task::Manifest { check: false, .. } => manifest::build(&root),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(findings) => {
            for finding in &findings {
                eprintln!("xtask: {finding}");
            }
            ExitCode::FAILURE
        }
    }
}

/// The workspace root: two levels above this crate's manifest.
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("the xtask crate sits two levels below the workspace root")
        .to_path_buf()
}
