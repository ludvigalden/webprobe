//! The command line's challenge-solver flags and the key they pair
//! with. One place decides what a run does about a challenge: by
//! default it is solved through CapSolver when the environment holds a
//! key, bounded by a per-process ceiling; `--respect-blocks` restores
//! what webprobe did before, when nothing was solved and the browser
//! was not kept from reporting itself as automated.

use std::io::Write as _;

use clap::Args;
use webprobe_driver::SolverLaunch;
use webprobe_report::{SECRET_FLOOR, SecretSource, SecretVault};

use crate::interrupt::{self, Shared};

/// The flags of both verbs that launch a browser.
#[derive(Args)]
pub(crate) struct SolverArgs {
    /// At most N automatic solves this run starts, whatever it meets. A
    /// solve counts once it is sent, and a failed one is never retried.
    /// One host gets two attempts, however they are reached. 0 sends
    /// nothing, ever
    #[arg(
        long,
        value_name = "N",
        default_value_t = webprobe_plan::policy::SOLVER_MAX_SOLVES_DEFAULT
    )]
    pub(crate) max_solves: usize,
    /// Respect the blocks a site puts up: a Cloudflare challenge or a
    /// CAPTCHA is left unsolved, and the browser is not kept from
    /// reporting itself as automated. Off by default, and left out of
    /// the help listing; the decision register records it
    #[arg(long, hide = true)]
    pub(crate) respect_blocks: bool,
}

impl SolverArgs {
    /// The key the environment holds, bound as a secret of the run so
    /// that no record, log or error can carry it. `Err` is a usage
    /// message naming the variable, never the value.
    pub(crate) fn key(&self, shared: &Shared) -> Result<Option<String>, String> {
        if self.respect_blocks {
            return Ok(None);
        }
        let Some(value) = std::env::var_os(webprobe_solver::KEY_ENV) else {
            return Ok(None);
        };
        let Some(key) = value.to_str().map(str::trim).filter(|key| !key.is_empty()) else {
            return Err(format!("{} is not valid Unicode", webprobe_solver::KEY_ENV));
        };
        if key.len() < SECRET_FLOOR {
            return Err(format!(
                "{} holds fewer than {SECRET_FLOOR} bytes, so it is no key",
                webprobe_solver::KEY_ENV
            ));
        }
        interrupt::lock(shared)
            .secrets
            .bind("capsolver-key", SecretSource::Env, key);
        Ok(Some(key.to_owned()))
    }

    /// What a launched browser is given for solving challenges: `None`
    /// when blocks are respected, else a solver, keyed or not.
    pub(crate) fn launch(&self, key: Option<String>) -> Option<SolverLaunch> {
        if self.respect_blocks {
            return None;
        }
        Some(SolverLaunch::new(key, self.max_solves))
    }
}

/// Write the solver's log lines to the run's log, one line each, with
/// the run's secrets redacted as every record's are.
pub(crate) fn log(lines: Vec<String>, secrets: &SecretVault) {
    for mut line in lines {
        if secrets.redact(&mut line).is_err() {
            line = "webprobe: capsolver: a solver log line could not be redacted".to_owned();
        }
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "webprobe: {line}");
    }
}
