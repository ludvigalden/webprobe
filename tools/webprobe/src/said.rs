//! Standard error outside the report: every line the verbs write there
//! quotes what a browser or a page may have said, so each is redacted
//! with the run's secrets.

use std::sync::OnceLock;

use webprobe_report::SecretVault;

static VAULT: OnceLock<SecretVault> = OnceLock::new();

/// The vault of this process's run.
pub(crate) fn redact_with(vault: &SecretVault) {
    let _ = VAULT.set(vault.clone());
}

pub(crate) fn line(mut said: String) {
    if let Some(vault) = VAULT.get()
        && vault.redact(&mut said).is_err()
    {
        said = "webprobe: a message could not be redacted".to_owned();
    }
    std::eprintln!("{said}");
}
