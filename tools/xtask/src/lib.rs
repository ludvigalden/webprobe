//! Repository maintenance tasks. Each task is run deliberately; none is
//! wired into a hook.

mod compat;
mod docfacts;
mod esrange;
mod jsonschema;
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
    /// Check that the ES packages' supported binary range covers the
    /// binary version in Cargo.toml
    Esrange,
    /// Check the schema-version promise against
    /// schema-compat/compat.lock.json: no breaking change to the compat
    /// corpus, the code lists or a JSON contract without a new major and
    /// its compatibility note
    Compat {
        /// The repository root to check; the workspace root by default
        #[arg(long, value_name = "DIR")]
        root: Option<PathBuf>,
        /// Rewrite the lock from the tree, when the check finds nothing
        /// but unrecorded additions or a bump with its note
        #[arg(long, conflicts_with = "init")]
        update: bool,
        /// Write the first lock; refused when one exists
        #[arg(long)]
        init: bool,
    },
    /// Run the compat check's cases: each a small tree under DIR laid
    /// over DIR/base, with the outcome its case.txt expects
    CompatCases {
        /// The directory of cases
        dir: PathBuf,
    },
}

/// Parse the task and run it.
pub fn run() -> ExitCode {
    let root = workspace_root();
    let outcome = match Cli::parse().task {
        Task::Lockcheck => lockcheck::run(&root),
        Task::Docfacts => docfacts::run(&root),
        Task::Esrange => esrange::run(&root),
        Task::Compat {
            root: given,
            update,
            init,
        } => {
            let mode = if init {
                compat::Mode::Init
            } else if update {
                compat::Mode::Update
            } else {
                compat::Mode::Check
            };
            compat::run(given.as_deref().unwrap_or(&root), mode)
        }
        Task::CompatCases { dir } => compat::cases(&dir),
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
