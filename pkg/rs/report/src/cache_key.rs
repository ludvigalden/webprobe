//! The result's `cache_key`: a digest of everything that decides a
//! document's result, so a host can memoise on it, or `None` where no
//! sound key exists.
//!
//! The preimage is UTF-8 text, each line ending in `\n`:
//!
//! ```text
//! webprobe-cache-key/1
//! webprobe <webprobe version>
//! document <sha256 of the document bytes>
//! schema <schema digest>
//! browser <class> <engine> <version> <variant or ->
//! set <name> <len>:<value>
//! header <name> <len>:<value>
//! host-file <rel path> <sha256>
//! ```
//!
//! `set` lines are one per effective pair, sorted by name; `header`
//! lines are a session `run` command's `headers`, named in lower case
//! and sorted, and absent where it gave none; `host-file`
//! lines are sorted by path. The webprobe version is part of the
//! preimage: a behaviour fix with an unchanged schema must miss, never
//! serve a stale result.

use std::fmt::Write as _;

use sha2::{Digest, Sha256};

/// The first line of every preimage; it versions the layout.
pub const PREIMAGE_HEADER: &str = "webprobe-cache-key/1";

/// The resolved browser a key pins: the four tokens `capabilities`
/// reports per class.
#[derive(Clone, Copy, Debug)]
pub struct BrowserPin<'a> {
    pub class: &'a str,
    pub engine: &'a str,
    pub version: &'a str,
    pub variant: Option<&'a str>,
}

/// What a key is derived from, and the facts that withhold it.
#[derive(Clone, Debug)]
pub struct CacheKeyInput<'a> {
    /// The version `webprobe --version` presents.
    pub webprobe_version: &'a str,
    /// Digest of the document bytes: stdin for `run`, the `kdl` string
    /// for a session `run`.
    pub document_sha256: &'a str,
    /// The schema digest `hello.schema` carries, verbatim.
    pub schema: &'a str,
    /// The resolved browser, `None` where its version is unknown.
    pub browser: Option<BrowserPin<'a>>,
    /// Every `--set` or `set` pair in the order given; the last of a
    /// name wins.
    pub sets: &'a [(String, String)],
    /// A session `run` command's request headers, none of them secret.
    pub headers: &'a [(String, String)],
    /// Each `run.json` `host_files` entry: path under the root, digest.
    pub host_files: &'a [(String, String)],
    /// A `set` value or a header is secret.
    pub secret_set: bool,
    /// The document has an `env` read or a `provider` step.
    pub env_or_provider: bool,
    /// `--browser-path` or `--light-binary` names the binary.
    pub browser_overridden: bool,
    /// `--map-host` or `--tls-host` is in force.
    pub host_mapped: bool,
    /// A persistent profile is reused.
    pub profile_reused: bool,
    /// A session command that does not start from clean state, or an
    /// `op`.
    pub not_clean: bool,
    /// Each imported fragment: its path under the document root and the
    /// digest of its bytes. The document bytes name the `import`, not
    /// what it brings in.
    pub imports: &'a [(String, String)],
    /// The document serves a directory or a command: its origin carries
    /// a port no other run shares.
    pub served: bool,
    /// A session's result-affecting `init` fields, as the digest of
    /// their canonical JSON; `None` outside a session.
    pub init_sha256: Option<&'a str>,
}

/// The key, or `None` when any condition withholds it: a secret, an
/// `env` read or a provider is either secret or absent from the
/// preimage, and no key is ever derived from a secret.
pub fn cache_key(input: &CacheKeyInput<'_>) -> Option<String> {
    if input.secret_set
        || input.env_or_provider
        || input.browser_overridden
        || input.host_mapped
        || input.profile_reused
        || input.not_clean
        || input.served
    {
        return None;
    }
    let browser = input.browser?;
    let mut preimage = String::new();
    let mut line = |text: &str| {
        preimage.push_str(text);
        preimage.push('\n');
    };
    line(PREIMAGE_HEADER);
    line(&format!("webprobe {}", input.webprobe_version));
    line(&format!("document {}", input.document_sha256));
    line(&format!("schema {}", input.schema));
    line(&format!(
        "browser {} {} {} {}",
        browser.class,
        browser.engine,
        browser.version,
        browser.variant.unwrap_or("-")
    ));
    if let Some(init) = input.init_sha256 {
        line(&format!("init {init}"));
    }
    let mut effective: Vec<(&str, &str)> = Vec::new();
    for (name, value) in input.sets {
        match effective.iter_mut().find(|(seen, _)| seen == name) {
            Some(entry) => entry.1 = value,
            None => effective.push((name, value)),
        }
    }
    effective.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    for (name, value) in effective {
        line(&format!("set {name} {}:{value}", value.len()));
    }
    let mut headers: Vec<(String, &str)> = input
        .headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.as_str()))
        .collect();
    headers.sort();
    for (name, value) in headers {
        line(&format!("header {name} {}:{value}", value.len()));
    }
    let mut files: Vec<&(String, String)> = input.host_files.iter().collect();
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()).then(a.1.cmp(&b.1)));
    for (path, digest) in files {
        line(&format!("host-file {path} {digest}"));
    }
    let mut imports: Vec<&(String, String)> = input.imports.iter().collect();
    imports.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()).then(a.1.cmp(&b.1)));
    for (path, digest) in imports {
        line(&format!("import {path} {digest}"));
    }
    let mut key = String::from("sha256:");
    for byte in Sha256::digest(preimage.as_bytes()) {
        let _ = write!(key, "{byte:02x}");
    }
    Some(key)
}
