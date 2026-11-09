//! One leased browser per engine, one capability fact per leg.

use std::process::ExitCode;

fn main() -> ExitCode {
    webprobe_engine_spike::run()
}
