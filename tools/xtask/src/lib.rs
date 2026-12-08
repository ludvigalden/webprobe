//! Repository maintenance tasks. Each task is run deliberately; none is
//! wired into a hook.

mod docfacts;
mod lockcheck;

use std::path::Path;
use std::path::PathBuf;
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
    /// Check that Cargo.lock admits only the pinned kdlith git source,
    /// no path dependency outside the workspace, no forbidden
    /// dependency, and no native-only crate under the vet library
    Lockcheck,
    /// Check that the usage docs state the class default reservations
    /// the lease crate defines
    Docfacts,
}

/// Parse the task and run it.
pub fn run() -> ExitCode {
    let root = workspace_root();
    let outcome = match Cli::parse().task {
        Task::Lockcheck => lockcheck::run(&root),
        Task::Docfacts => docfacts::run(&root),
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
