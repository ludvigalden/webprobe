//! Gathers the per-run managed-policy evidence for client-cert runs on
//! the managed full browser. Root only.

use std::process::ExitCode;

fn main() -> ExitCode {
    webprobe_policy_spike::run()
}
