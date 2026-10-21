//! The webprobe CLI entry point: a thin main over `webprobe::run`.

use std::process::ExitCode;

fn main() -> ExitCode {
    webprobe::run().into()
}
