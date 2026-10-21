//! Repository maintenance tasks, run by hand from the workspace root:
//! `cargo run -p xtask -- <task>`.

use std::process::ExitCode;

fn main() -> ExitCode {
    xtask::run()
}
