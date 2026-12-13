//! The flags of both verbs that launch a browser, and the key the
//! solving step pairs with. The code applies the solving step, on by
//! default when the environment holds the key; `--declared-automation`
//! withholds it.

use std::io::Write as _;

use clap::Args;
use webprobe_driver::SolverLaunch;
use webprobe_report::{SECRET_FLOOR, SecretSource, SecretVault};

use crate::interrupt::{self, Shared};

/// The flags of both verbs that launch a browser.
#[derive(Args)]
pub(crate) struct SolverArgs {
    /// At most N automatic solves this run starts. A solve counts once
    /// sent; a failed one is never retried. 0 sends nothing, ever
    #[arg(
        long,
        value_name = "N",
        default_value_t = webprobe_plan::policy::SOLVER_MAX_SOLVES_DEFAULT
    )]
    pub(crate) max_solves: usize,
    /// Make clear to the site's owner that this is automation, and
    /// follow the owner's instructions for automation. Off by default
    #[arg(long, hide = true)]
    pub(crate) declared_automation: bool,
}

impl SolverArgs {
    /// The key the environment holds, bound as a secret of the run so
    /// that no record, log or error can carry it. `Err` is a usage
    /// message naming the variable, never the value. `None` when
    /// automation is declared, or when the environment holds no key.
    pub(crate) fn key(&self, shared: &Shared) -> Result<Option<String>, String> {
        if self.declared_automation {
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
            .bind("solving-key", SecretSource::Env, key);
        Ok(Some(key.to_owned()))
    }

    /// The solving step a launched browser is given: `None` when
    /// automation is declared, else a launch, keyed or not. The one
    /// place the flag is read for a browser; what follows from it is
    /// [`webprobe_solver::automation_reported`].
    pub(crate) fn step(&self, key: Option<String>) -> Option<SolverLaunch> {
        if self.declared_automation {
            return None;
        }
        Some(SolverLaunch::new(key, self.max_solves))
    }
}

/// Write the solving step's log lines to the run's log, one line each,
/// with the run's secrets redacted as every record's are.
pub(crate) fn log(lines: Vec<String>, secrets: &SecretVault) {
    for mut line in lines {
        if secrets.redact(&mut line).is_err() {
            line = "webprobe: solving: a log line could not be redacted".to_owned();
        }
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "webprobe: {line}");
    }
}
