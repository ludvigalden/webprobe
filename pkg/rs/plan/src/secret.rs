//! The reference a `secret` step names. A document names a secret by
//! reference, never by value: the reference's head says which source
//! answers it, and what follows is that source's own key. Nothing here
//! reads an environment, runs a program or holds a value.

use crate::policy::SECRET_REFERENCE_MAX_BYTES;

/// The head of a 1Password secret reference.
pub const ONEPASSWORD_PREFIX: &str = "op://";

/// The head of a reference into the environment.
pub const ENV_PREFIX: &str = "env:";

/// The source that answers one secret reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretSource {
    /// `op://vault/item/[section/]field`: the 1Password CLI, asked with
    /// `op read <reference>`.
    OnePassword,
    /// `env:NAME`: the environment variable `NAME`.
    Env,
    /// `<name>:<key>`: the command source `name`, declared once in the
    /// provider manifest.
    Command(String),
}

impl SecretSource {
    /// The source kind as an error names it: `op`, `env` or `command`.
    pub fn spelling(&self) -> &'static str {
        match self {
            SecretSource::OnePassword => "op",
            SecretSource::Env => "env",
            SecretSource::Command(_) => "command",
        }
    }
}

/// One reference, told into its source and what that source is asked
/// for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretReference {
    pub source: SecretSource,
    /// What the source is asked for: the whole `op://…` reference, the
    /// variable's name, or the key after the command source's name.
    pub path: String,
}

/// Whether `name` is a declared source's name: the schema's `Ident`
/// spelling, judged here because a reference is one string the schema
/// does not split.
fn ident(name: &str) -> bool {
    let alnum = |part: &str| {
        part.bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    };
    let mut parts = name.split('-');
    let first = parts.next().unwrap_or("");
    first.starts_with(|lead: char| lead.is_ascii_lowercase())
        && alnum(first)
        && parts.all(|part| !part.is_empty() && alnum(part))
}

/// Whether `name` spells an environment variable: a letter or `_`, then
/// letters, digits and `_`.
fn env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let lead = bytes
        .first()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_');
    lead && bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

/// Tell one secret reference into its source and its key. `Err` says
/// what is wrong with the reference, which is not a secret: it may name
/// it whole.
pub fn parse(reference: &str) -> Result<SecretReference, String> {
    let wrong = |why: String| format!("`secret {reference:?}` {why}");
    if reference.len() > SECRET_REFERENCE_MAX_BYTES {
        return Err(wrong(format!(
            "is longer than {SECRET_REFERENCE_MAX_BYTES} bytes"
        )));
    }
    if reference.trim() != reference {
        return Err(wrong("begins or ends with whitespace".to_owned()));
    }
    if reference.chars().any(char::is_control) {
        return Err(wrong("holds a control character".to_owned()));
    }
    if reference.contains("${") {
        return Err(wrong(
            "interpolates a name: a reference is written whole, since nothing can be known to \
             stand for a secret before the run"
                .to_owned(),
        ));
    }
    if let Some(rest) = reference.strip_prefix(ONEPASSWORD_PREFIX) {
        // `op read` takes the whole reference, and wants a vault, an
        // item and a field; a section may stand between the last two.
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() < 3 || parts.iter().any(|part| part.is_empty()) {
            return Err(wrong(
                "is no `op://vault/item/[section/]field` reference".to_owned(),
            ));
        }
        return Ok(SecretReference {
            source: SecretSource::OnePassword,
            path: reference.to_owned(),
        });
    }
    if let Some(name) = reference.strip_prefix(ENV_PREFIX) {
        if !env_name(name) {
            return Err(wrong(
                "names no environment variable: `env:NAME` takes a name of letters, digits and \
                 `_`"
                .to_owned(),
            ));
        }
        return Ok(SecretReference {
            source: SecretSource::Env,
            path: name.to_owned(),
        });
    }
    let Some((name, path)) = reference.split_once(':') else {
        return Err(wrong(
            "names no source: write `op://…`, `env:NAME`, or `<source>:<key>` for a command \
             source the manifest declares"
                .to_owned(),
        ));
    };
    if !ident(name) {
        return Err(wrong(
            "names no command source: a source's name is lowercase letters and digits joined by \
             `-`"
            .to_owned(),
        ));
    }
    if path.is_empty() {
        return Err(wrong(format!("names the source `{name}` and no key")));
    }
    if path.starts_with('-') {
        return Err(wrong(format!(
            "names a key that begins with `-`, which the source `{name}` would read as one of \
             its own flags; a key is never an option"
        )));
    }
    Ok(SecretReference {
        source: SecretSource::Command(name.to_owned()),
        path: path.to_owned(),
    })
}
