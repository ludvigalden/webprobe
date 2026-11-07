//! Repository maintenance tasks. Each task is run deliberately; none is
//! wired into a hook.

mod cdp;
mod lockcheck;
mod manifest;
mod regen;
mod release;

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
    /// Regenerate the driver's CDP protocol types from the vendored
    /// subset; --check compares offline, --vendor re-extracts the subset
    /// from upstream first
    Cdp {
        /// Compare against the committed types instead of writing; any
        /// difference fails
        #[arg(long, conflicts_with = "vendor")]
        check: bool,
        /// Download the pinned upstream protocol files, verify their
        /// sha256 and re-extract the subset before regenerating
        #[arg(long)]
        vendor: bool,
    },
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
    /// Build and package the release archive for the workspace
    /// version — the deterministic tarball, its .sha256 sidecar, and
    /// the rendered formula; tagging, pushing and the tap update stay
    /// operator actions
    Release {
        /// Validate the release surface (version, triple, formula
        /// templates) without building
        #[arg(long)]
        check: bool,
        /// Build for an explicit rustc target triple instead of the
        /// host's (the darwin cross legs)
        #[arg(long, value_name = "TRIPLE")]
        target: Option<String>,
    },
}

/// Parse the task and run it.
pub fn run() -> ExitCode {
    let root = workspace_root();
    let outcome = match Cli::parse().task {
        Task::Regen { check } => regen::run(&root, check),
        Task::Lockcheck => lockcheck::run(&root),
        Task::Cdp { check: true, .. } => cdp::check(&root),
        Task::Cdp { vendor: true, .. } => cdp::vendor(&root),
        Task::Cdp { .. } => cdp::regen(&root),
        Task::Manifest { check: true, file } => {
            manifest::check(&file.unwrap_or_else(|| root.join(manifest::MANIFEST)))
        }
        Task::Manifest { check: false, .. } => manifest::build(&root),
        Task::Release { check: true, .. } => release::check(),
        Task::Release {
            check: false,
            target,
        } => release::run(&root, target.as_deref()),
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
