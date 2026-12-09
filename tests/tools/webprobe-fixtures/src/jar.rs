//! The cookie-jar contract cases: the JSON Schema committed at
//! `contracts/webprobe-cookie-jar-1.schema.json` against jar documents,
//! the examples the usage documents show and the jars the binary writes.
//!
//! A case names its document (or `doc=`) in the `jar` category, and
//! `expect=valid|invalid` says what the schema must make of it. An
//! `invalid` case shows the schema can refuse. The harness's own
//! validator (`jsonschema.rs`) reads the keywords the committed schemas
//! use and fails on any other it meets.
//!
//! A `verb=run` case's `jar=<path>` (see `run.rs`) holds the jar the
//! binary wrote under the case's root to the same schema.

use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::jsonschema::Fault;
use crate::manifest::Case;

/// The category whose cases judge jar documents.
pub(crate) const CATEGORY: &str = "jar";

/// The schema file's name under the contracts directory.
pub(crate) const SCHEMA: &str = "webprobe-cookie-jar-1.schema.json";

/// Whether `value` meets the committed jar schema, or the first place
/// it does not.
fn validate(value: &Value) -> Result<(), Fault> {
    crate::contracts()
        .map_err(Fault::Broken)?
        .validate(SCHEMA, "", value)
}

/// Run one jar case.
pub(crate) fn one(suite: &Path, case: &Case) -> Result<String, String> {
    let doc = suite
        .join(&case.category)
        .join(case.option("doc").unwrap_or(&case.id));
    let text = fs::read_to_string(&doc).map_err(|error| format!("{}: {error}", doc.display()))?;
    let value: Value =
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", doc.display()))?;
    let verdict = validate(&value);
    match (case.option("expect"), verdict) {
        (Some("valid"), Ok(())) => Ok("  valid".to_owned()),
        (Some("valid"), Err(why)) => Err(format!("the schema refuses it: {why}")),
        (Some("invalid"), Err(Fault::Refused(why))) => Ok(format!("  refused: {why}")),
        (Some("invalid"), Err(fault @ Fault::Broken(_))) => Err(fault.to_string()),
        (Some("invalid"), Ok(())) => Err("the schema accepts a document it must refuse".to_owned()),
        (other, _) => Err(format!("expect={other:?} is not valid or invalid")),
    }
}

/// The jar the binary wrote at `path` meets the schema, and the run's
/// result record names the file's digest as `jar_sha256` beside its `sha256`.
/// The first problem, or none.
pub(crate) fn written(path: &Path, results: &str, wants_urls: bool) -> Option<String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => return Some(format!("the saved jar {}: {error}", path.display())),
    };
    let value: Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(error) => return Some(format!("the saved jar is not JSON: {error}")),
    };
    if let Err(why) = validate(&value) {
        return Some(format!("the saved jar breaks the schema: {why}"));
    }
    if value.get("saved_at").is_none() {
        return Some("the saved jar has no `saved_at`".to_owned());
    }
    if wants_urls && value.get("urls").is_none() {
        return Some("the saved jar has no `urls`".to_owned());
    }
    let digest = crate::run::sha256(&bytes);
    let named = format!("\"jar_sha256\":\"{digest}\"");
    let kind = "\"kind\":\"cookie-jar\"";
    if !results.contains(&named) || !results.contains(kind) {
        return Some(format!(
            "the run's artifact record names no cookie-jar with jar_sha256 {digest}"
        ));
    }
    None
}
