//! The cookie-jar contract cases: the JSON Schema committed at
//! `contracts/webprobe-cookie-jar-1.schema.json` against jar documents,
//! the examples the usage documents show and the jars the binary writes.
//!
//! A case names its document (or `doc=`) in the `jar` category, and
//! `expect=valid|invalid` says what the schema must make of it. An
//! `invalid` case shows the schema can refuse. The harness holds no
//! JSON Schema library: the validator below reads the keywords the
//! committed schema uses (`type`, `const`, `required`, `properties`,
//! `items`, `pattern`, `minLength` and a `$ref` into `$defs`) and fails
//! on any other it meets, so a keyword added to the schema is a keyword
//! the validator must learn first.
//!
//! A `verb=run` case's `jar=<path>` (see `run.rs`) holds the jar the
//! binary wrote under the case's root to the same schema.

use std::fs;
use std::path::Path;

use regex::Regex;
use serde_json::Value;

use crate::manifest::Case;

/// The category whose cases judge jar documents.
pub(crate) const CATEGORY: &str = "jar";

/// The schema file's name under the contracts directory.
pub(crate) const SCHEMA: &str = "webprobe-cookie-jar-1.schema.json";

static CONTRACTS: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Name the contracts directory the run reads the schema from.
pub(crate) fn use_contracts(dir: std::path::PathBuf) {
    let _ = CONTRACTS.set(dir);
}

/// Read the committed schema.
pub(crate) fn schema() -> Result<Value, String> {
    let contracts = CONTRACTS
        .get()
        .ok_or_else(|| "the contracts directory was never named".to_owned())?;
    let path = contracts.join(SCHEMA);
    let text = fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
}

/// Run one jar case.
pub(crate) fn one(suite: &Path, case: &Case) -> Result<String, String> {
    let doc = suite
        .join(&case.category)
        .join(case.option("doc").unwrap_or(&case.id));
    let text = fs::read_to_string(&doc).map_err(|error| format!("{}: {error}", doc.display()))?;
    let value: Value =
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", doc.display()))?;
    let schema = schema()?;
    let verdict = validate(&schema, &value);
    match (case.option("expect"), verdict) {
        (Some("valid"), Ok(())) => Ok("  valid".to_owned()),
        (Some("valid"), Err(why)) => Err(format!("the schema refuses it: {why}")),
        (Some("invalid"), Err(why)) => Ok(format!("  refused: {why}")),
        (Some("invalid"), Ok(())) => Err("the schema accepts a document it must refuse".to_owned()),
        (other, _) => Err(format!("expect={other:?} is not valid or invalid")),
    }
}

/// Whether `value` meets `schema`, or the first place it does not.
pub(crate) fn validate(schema: &Value, value: &Value) -> Result<(), String> {
    check(schema, schema, value, "$")
}

/// Keywords that annotate and never judge.
const ANNOTATIONS: [&str; 6] = [
    "$schema",
    "$id",
    "title",
    "description",
    "$comment",
    "$defs",
];

fn check(root: &Value, schema: &Value, value: &Value, at: &str) -> Result<(), String> {
    let Some(keywords) = schema.as_object() else {
        return Err(format!("{at}: the schema is no object"));
    };
    for (keyword, rule) in keywords {
        match keyword.as_str() {
            key if ANNOTATIONS.contains(&key) => {}
            "$ref" => {
                let target = rule
                    .as_str()
                    .and_then(|pointer| pointer.strip_prefix('#'))
                    .and_then(|pointer| root.pointer(pointer))
                    .ok_or_else(|| format!("{at}: $ref {rule} resolves nowhere"))?;
                check(root, target, value, at)?;
            }
            "type" => {
                let names: Vec<&str> = match rule {
                    Value::String(name) => vec![name.as_str()],
                    Value::Array(list) => list.iter().filter_map(Value::as_str).collect(),
                    _ => return Err(format!("{at}: type is neither a name nor a list")),
                };
                if !names.iter().any(|name| is_type(name, value)) {
                    return Err(format!("{at}: not of type {}", names.join(" or ")));
                }
            }
            "const" => {
                if rule != value {
                    return Err(format!("{at}: is not {rule}"));
                }
            }
            "required" => {
                if let Some(object) = value.as_object() {
                    for name in rule
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                    {
                        if !object.contains_key(name) {
                            return Err(format!("{at}: lacks `{name}`"));
                        }
                    }
                }
            }
            "properties" => {
                if let (Some(object), Some(rules)) = (value.as_object(), rule.as_object()) {
                    for (name, rule) in rules {
                        if let Some(held) = object.get(name) {
                            check(root, rule, held, &format!("{at}.{name}"))?;
                        }
                    }
                }
            }
            "items" => {
                if let Some(list) = value.as_array() {
                    for (index, held) in list.iter().enumerate() {
                        check(root, rule, held, &format!("{at}[{index}]"))?;
                    }
                }
            }
            "pattern" => {
                if let Some(text) = value.as_str() {
                    let pattern = rule
                        .as_str()
                        .ok_or_else(|| format!("{at}: pattern is no string"))?;
                    let regex =
                        Regex::new(pattern).map_err(|error| format!("{at}: pattern: {error}"))?;
                    if !regex.is_match(text) {
                        return Err(format!("{at}: {text:?} does not match {pattern}"));
                    }
                }
            }
            "minLength" => {
                if let (Some(text), Some(least)) = (value.as_str(), rule.as_u64())
                    && (text.chars().count() as u64) < least
                {
                    return Err(format!("{at}: shorter than {least}"));
                }
            }
            other => return Err(format!("{at}: the validator reads no `{other}` keyword")),
        }
    }
    Ok(())
}

fn is_type(name: &str, value: &Value) -> bool {
    match name {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        _ => false,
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
    let schema = match schema() {
        Ok(schema) => schema,
        Err(why) => return Some(why),
    };
    if let Err(why) = validate(&schema, &value) {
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
