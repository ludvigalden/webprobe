//! The adapter's entry point: a thin main over
//! `webprobe_relmap_adapter::run`.

use std::process::ExitCode;

fn main() -> ExitCode {
    webprobe_relmap_adapter::run()
}
