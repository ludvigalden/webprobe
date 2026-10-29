//! Runs the committed `browsers` install fixture suite against a built
//! `webprobe`.

use std::process::ExitCode;

fn main() -> ExitCode {
    webprobe_install_fixtures::run()
}
