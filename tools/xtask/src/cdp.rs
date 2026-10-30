//! The driver's CDP protocol types: a vendored protocol subset and the
//! Rust module tree generated from it. The subset, the offline and
//! network forms, and the failure modes are described in this crate's
//! README.

mod emit;
mod subset;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha256};
use ureq::Agent;

use crate::regen::{compare, rustfmt, write};
use subset::Vendored;

const PROTOCOL_DIR: &str = "pkg/rs/driver/protocol";
const OUT_DIR: &str = "pkg/rs/driver/src/protocol";
const METHODS: &str = "lightpanda-methods.txt";
/// Upstream protocol files are about 1.5 MB; nothing larger is read.
const JSON_LIMIT: u64 = 8 << 20;

/// Regenerate `src/protocol/` from the vendored files, offline.
pub(crate) fn regen(root: &Path) -> Result<(), Vec<String>> {
    let files = generate(root)?;
    write(&files, &root.join(OUT_DIR), "cdp")?;
    println!("ok: regenerated {OUT_DIR} ({} files)", files.len());
    Ok(())
}

/// Validate the vendored files and compare `src/protocol/` with what
/// they generate, offline; nothing is written.
pub(crate) fn check(root: &Path) -> Result<(), Vec<String>> {
    let files = generate(root)?;
    let findings = compare(&files, &root.join(OUT_DIR), OUT_DIR, "cdp")?;
    if findings.is_empty() {
        println!("ok: {OUT_DIR} is current ({} files)", files.len());
        return Ok(());
    }
    Err(findings)
}

/// Re-extract the subset from upstream, write the vendored files, and
/// regenerate. A hash mismatch, an unreachable source or a missing name
/// writes nothing.
pub(crate) fn vendor(root: &Path) -> Result<(), Vec<String>> {
    ordered()?;
    let dir = root.join(PROTOCOL_DIR);
    let lightpanda = read_json(&dir.join(subset::LIGHTPANDA))?;
    let net = net();
    let mut upstream = Vec::new();
    let mut findings = Vec::new();
    for source in subset::UPSTREAM {
        match fetch(&net, source.url, source.sha256) {
            Ok(value) => upstream.push((source.file, value)),
            Err(finding) => findings.push(finding),
        }
    }
    if !findings.is_empty() {
        return Err(findings);
    }
    let extracted = subset::extract(&upstream, &lightpanda)?;
    let mut texts = Vec::new();
    for (file, value) in &extracted {
        texts.push((*file, canonical(value)?));
    }
    // Generate from the extracted files before anything is written.
    let mut parsed: Vec<(&str, Value)> = extracted;
    parsed.push((subset::LIGHTPANDA, lightpanda));
    generate_from(&parsed, &read_methods(&dir)?)?;
    for (file, text) in texts {
        let path = dir.join(file);
        fs::write(&path, text)
            .map_err(|error| vec![format!("cdp: cannot write {}: {error}", path.display())])?;
    }
    println!("ok: vendored the protocol subset into {PROTOCOL_DIR}");
    regen(root)
}

/// Read, validate and generate. Every vendored file must be canonical.
fn generate(root: &Path) -> Result<Vec<(String, String)>, Vec<String>> {
    ordered()?;
    let dir = root.join(PROTOCOL_DIR);
    let mut files = Vec::new();
    let mut findings = Vec::new();
    for file in subset::FILES {
        let path = dir.join(file);
        let text = fs::read_to_string(&path)
            .map_err(|error| vec![format!("cdp: cannot read {}: {error}", path.display())])?;
        let value: Value = match serde_json::from_str(&text) {
            Ok(value) => value,
            Err(error) => {
                findings.push(format!("cdp: {PROTOCOL_DIR}/{file} is not JSON: {error}"));
                continue;
            }
        };
        match canonical(&value) {
            Ok(canonical) if canonical == text => {}
            Ok(_) => findings.push(format!(
                "cdp: {PROTOCOL_DIR}/{file} is not in canonical form"
            )),
            Err(error) => findings.extend(error),
        }
        files.push((file, value));
    }
    if !findings.is_empty() {
        return Err(findings);
    }
    generate_from(&files, &read_methods(&dir)?)
}

fn generate_from(
    files: &[(&str, Value)],
    methods: &[String],
) -> Result<Vec<(String, String)>, Vec<String>> {
    let vendored = subset::validate(files)?;
    let shapes = emit::shapes(&vendored);
    if !shapes.is_empty() {
        return Err(shapes);
    }
    check_methods(&vendored, methods)?;
    let raw = emit::Protocol::new(&vendored).files(methods)?;
    let mut out = Vec::with_capacity(raw.len());
    for (path, source) in raw {
        let formatted =
            rustfmt(&source).map_err(|reason| vec![format!("cdp: {path}: {reason}")])?;
        out.push((path, formatted));
    }
    Ok(out)
}

/// The light backend's method list: sorted, unique, `#` comments, and
/// every method a vendored command.
fn read_methods(dir: &Path) -> Result<Vec<String>, Vec<String>> {
    let path = dir.join(METHODS);
    let text = fs::read_to_string(&path)
        .map_err(|error| vec![format!("cdp: cannot read {}: {error}", path.display())])?;
    let methods: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect();
    let mut findings = Vec::new();
    for pair in methods.windows(2) {
        if pair[0] == pair[1] {
            findings.push(format!("cdp: {METHODS} lists `{}` twice", pair[0]));
        } else if pair[0] > pair[1] {
            findings.push(format!("cdp: {METHODS} is not sorted at `{}`", pair[1]));
        }
    }
    if findings.is_empty() {
        Ok(methods)
    } else {
        Err(findings)
    }
}

fn check_methods(vendored: &[Vendored<'_>], methods: &[String]) -> Result<(), Vec<String>> {
    let known: BTreeSet<String> = vendored
        .iter()
        .flat_map(|domain| {
            domain.list("commands").iter().filter_map(move |command| {
                command
                    .get("name")
                    .and_then(Value::as_str)
                    .map(|name| format!("{}.{name}", domain.name))
            })
        })
        .collect();
    let findings: Vec<String> = methods
        .iter()
        .filter(|method| !known.contains(*method))
        .map(|method| format!("cdp: {METHODS} names `{method}`, which is not a vendored command"))
        .collect();
    if findings.is_empty() {
        Ok(())
    } else {
        Err(findings)
    }
}

/// The canonical text of a vendored file: two-space indent, keys in
/// the order read, a trailing newline.
fn canonical(value: &Value) -> Result<String, Vec<String>> {
    let mut text = serde_json::to_string_pretty(value)
        .map_err(|error| vec![format!("cdp: cannot serialize: {error}")])?;
    text.push('\n');
    Ok(text)
}

/// Canonical form keeps upstream key order, which needs an
/// order-preserving JSON map; fail rather than silently sort.
fn ordered() -> Result<(), Vec<String>> {
    let probe: Value =
        serde_json::from_str(r#"{"b":0,"a":0}"#).map_err(|error| vec![format!("cdp: {error}")])?;
    match probe.as_object().and_then(|map| map.keys().next()) {
        Some(first) if first == "b" => Ok(()),
        _ => Err(vec![
            "cdp: serde_json does not preserve key order in this build".to_owned(),
        ]),
    }
}

fn read_json(path: &Path) -> Result<Value, Vec<String>> {
    let text = fs::read_to_string(path)
        .map_err(|error| vec![format!("cdp: cannot read {}: {error}", path.display())])?;
    serde_json::from_str(&text)
        .map_err(|error| vec![format!("cdp: {} is not JSON: {error}", path.display())])
}

fn net() -> Agent {
    Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_connect(Some(std::time::Duration::from_secs(30)))
        .timeout_recv_body(Some(std::time::Duration::from_secs(60)))
        .accept_encoding(ureq::config::AutoHeaderValue::None)
        .build()
        .into()
}

fn fetch(agent: &Agent, url: &str, sha256: &str) -> Result<Value, String> {
    let response = agent
        .get(url)
        .call()
        .map_err(|error| format!("cdp: GET {url}: {error}"))?;
    let bytes = response
        .into_body()
        .into_with_config()
        .limit(JSON_LIMIT)
        .read_to_vec()
        .map_err(|error| format!("cdp: GET {url}: {error}"))?;
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if digest != sha256 {
        return Err(format!(
            "cdp: {url} has sha256 {digest}, but {sha256} is pinned"
        ));
    }
    serde_json::from_slice(&bytes).map_err(|error| format!("cdp: {url} is not JSON: {error}"))
}
