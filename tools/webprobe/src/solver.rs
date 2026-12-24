//! The flags of both verbs that launch a browser, and the key the
//! solving step pairs with. The code applies the solving step, on by
//! default when a key is held: in the environment, or in the 1Password
//! item a file names; `--declared-automation` withholds it.

use std::io::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use clap::Args;
use webprobe_driver::SolverLaunch;
use webprobe_report::{SECRET_FLOOR, SecretSource, SecretVault};
use webprobe_solver::{Client, Later};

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

/// The key of the solving step: the environment's, or one still to be
/// read from the item a file names.
pub(crate) enum Key {
    Held(String),
    Named(Later),
}

/// The most bytes a key may hold.
const KEY_MAX: u64 = 4096;

impl SolverArgs {
    /// The key the environment holds, bound as a secret of the run so
    /// that no record, log or error can carry it, else the item the
    /// reference file names, read later. `Err` is a usage message naming
    /// the variable, never the value. `None` when automation is declared,
    /// or when there is neither.
    pub(crate) fn key(&self, shared: &Shared) -> Result<Option<Key>, String> {
        if self.declared_automation {
            return Ok(None);
        }
        let vault = interrupt::lock(shared).secrets.clone();
        let Some(value) = std::env::var_os(webprobe_solver::KEY_ENV).filter(|v| !v.is_empty())
        else {
            return Ok(named(vault).map(Key::Named));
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
        vault.bind("solving-key", SecretSource::Env, key);
        Ok(Some(Key::Held(key.to_owned())))
    }

    /// The solving step a launched browser is given: `None` when
    /// automation is declared, else a launch, keyed or not. The one
    /// place the flag is read for a browser; what follows from it is
    /// [`webprobe_solver::automation_reported`].
    pub(crate) fn step(&self, key: Option<Key>) -> Option<SolverLaunch> {
        if self.declared_automation {
            return None;
        }
        Some(match key {
            Some(Key::Named(later)) => SolverLaunch::later(later, self.max_solves),
            Some(Key::Held(key)) => SolverLaunch::new(Some(key), self.max_solves),
            None => SolverLaunch::new(None, self.max_solves),
        })
    }
}

/// `webprobe/solver-key.ref` under `XDG_CONFIG_HOME`, else `~/.config`.
fn reference_file() -> Option<PathBuf> {
    let set = |name| {
        std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let config = set("XDG_CONFIG_HOME").or_else(|| Some(set("HOME")?.join(".config")))?;
    Some(config.join("webprobe").join("solver-key.ref"))
}

/// The item the reference file names, to be read with `op` when a solve
/// needs it. `None` without the file, and without the service account
/// token: an `op` that would ask a person to unlock is never run.
fn named(vault: SecretVault) -> Option<Later> {
    std::env::var_os("OP_SERVICE_ACCOUNT_TOKEN").filter(|v| !v.is_empty())?;
    let file = reference_file()?;
    let text = std::fs::read_to_string(&file).ok()?;
    let reference = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))?
        .to_owned();
    Some(Later::new(move |bound| {
        let key = op_read(&file, &reference, bound)?;
        vault.bind("solving-key", SecretSource::OnePassword, &key);
        Ok(Client::production(key))
    }))
}

/// One `op read` of `reference`, within `bound`. `op` gets what the
/// `secret` step's `op` gets of the environment. What goes wrong is said
/// without a word of what it printed, and a line that is no reference is
/// not shown: it may be a key put there by mistake.
fn op_read(file: &std::path::Path, reference: &str, bound: Duration) -> Result<String, String> {
    if !reference.starts_with("op://") {
        return Err(format!("{} holds no op:// reference", file.display()));
    }
    let unread = |why: &str| format!("the key could not be read from {reference} ({why})");
    let env: Vec<(&str, std::ffi::OsString)> = ["PATH", "HOME", "LANG"]
        .into_iter()
        .chain(webprobe_provider::secret::OP_ENV_PASS)
        .filter_map(|name| Some((name, std::env::var_os(name)?)))
        .collect();
    let (ended_well, out) = webprobe_lease::launch_bounded(
        webprobe_provider::secret::OP_PROGRAM,
        &["read", "--no-newline", reference],
        &env,
        KEY_MAX + 1,
        bound,
    )
    .map_err(|_| unread("`op` could not be run"))?
    .ok_or_else(|| unread("`op read` did not answer in time"))?;
    if !ended_well {
        return Err(unread("`op read` failed; the item or field may be missing"));
    }
    let key = String::from_utf8(out).map_err(|_| unread("it holds no key"))?;
    if key.len() < SECRET_FLOOR
        || key.len() as u64 > KEY_MAX
        || webprobe_provider::secret::validate(&key).is_err()
    {
        return Err(unread("it holds no key"));
    }
    Ok(key)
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
