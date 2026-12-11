//! Runs the challenge solver fixture suite: the ledger's limits, the
//! pass over a scripted page, and the command line's flags.

use std::process::ExitCode;

fn main() -> ExitCode {
    webprobe_solver_fixtures::run()
}
