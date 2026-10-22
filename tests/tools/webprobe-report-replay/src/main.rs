//! Replays one outcome script through the report crate and exits with
//! the code it computes.

use std::process::ExitCode;

fn main() -> ExitCode {
    webprobe_report_replay::run()
}
