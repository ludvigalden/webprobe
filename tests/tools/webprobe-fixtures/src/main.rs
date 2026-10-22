//! Runs the committed `vet` fixture suite against a built `webprobe`.

use std::process::ExitCode;

fn main() -> ExitCode {
    webprobe_fixtures::run()
}
