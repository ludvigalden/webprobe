//! The lock's JSON form: reading it, writing it canonically, and
//! comparing two locks of one major.

use serde_json::{Map, Value, json};

use super::{FORMAT, Snapshot, changed_prefix, code_list_path};
use crate::jsonschema;

pub(super) fn parse(text: &str) -> Result<Snapshot, String> {
    let value: Value =
        serde_json::from_str(text).map_err(|error| format!("is not JSON: {error}"))?;
    let object = value.as_object().ok_or("is not an object")?;
    if object.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return Err(format!("`format` is not \"{FORMAT}\""));
    }
    let version = object
        .get("schema_version")
        .and_then(Value::as_u64)
        .ok_or("`schema_version` is not a whole number")?;
    let strings = |value: &Value| -> Option<Vec<String>> {
        value
            .as_array()?
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect()
    };
    let corpus = object
        .get("corpus")
        .and_then(Value::as_object)
        .ok_or("`corpus` is not an object")?
        .iter()
        .map(|(file, digest)| Some((file.clone(), digest.as_str()?.to_owned())))
        .collect::<Option<_>>()
        .ok_or("a `corpus` digest is not a string")?;
    let rows = object
        .get("expect")
        .and_then(strings)
        .ok_or("`expect` is not a list of rows")?;
    let codes = object
        .get("codes")
        .and_then(Value::as_object)
        .ok_or("`codes` is not an object")?
        .iter()
        .map(|(name, list)| Some((name.clone(), strings(list)?)))
        .collect::<Option<_>>()
        .ok_or("a `codes` list is not a list of strings")?;
    let contracts = object
        .get("contracts")
        .and_then(Value::as_object)
        .ok_or("`contracts` is not an object")?
        .iter()
        .map(|(file, schema)| (file.clone(), schema.clone()))
        .collect();
    Ok(Snapshot {
        version,
        corpus,
        rows,
        codes,
        contracts,
    })
}

/// The lock for `snapshot` in its one canonical form: every object's
/// keys sorted, at every depth, whatever order the JSON map keeps, two
/// spaces of indent and a final newline. The same snapshot always
/// renders to the same bytes, however xtask was built.
pub(super) fn render(snapshot: &Snapshot) -> String {
    let lock = json!({
        "format": FORMAT,
        "schema_version": snapshot.version,
        "corpus": snapshot.corpus,
        "expect": snapshot.rows,
        "codes": snapshot.codes,
        "contracts": snapshot.contracts.iter().map(|(file, schema)| (file.clone(), schema.clone())).collect::<Map<_, _>>(),
    });
    let mut text = serde_json::to_string_pretty(&sorted(&lock)).expect("a lock serializes");
    text.push('\n');
    text
}

/// `value` with every object's keys inserted in sorted order.
fn sorted(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for key in keys {
                out.insert(key.clone(), sorted(&map[key]));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
        other => other.clone(),
    }
}

/// What `lock` dropped or changed of `base`, an earlier lock of the
/// same major: within a major a lock only grows.
pub(super) fn shrinks(base: &Snapshot, lock: &Snapshot, at: &str) -> Vec<String> {
    let mut found = Vec::new();
    let lost = |what: String| {
        format!(
            "{what}, which the lock at {at} records under version {}: within a major the lock only grows",
            base.version
        )
    };
    for (file, digest) in &base.corpus {
        match lock.corpus.get(file) {
            None => found.push(lost(format!("the lock drops corpus file {file}"))),
            Some(now) if now != digest => {
                found.push(lost(format!("the lock changes the digest of {file}")))
            }
            Some(_) => {}
        }
    }
    for row in &base.rows {
        if !lock.rows.contains(row) {
            found.push(lost(format!("the lock drops the row `{row}`")));
        }
    }
    for (name, list) in &base.codes {
        let change = match lock.codes.get(name) {
            None => Some("the list is gone".to_owned()),
            Some(now) => changed_prefix(list, now),
        };
        if let Some(change) = change {
            found.push(lost(format!(
                "the lock's {}: {change}",
                code_list_path(name)
            )));
        }
    }
    found.extend(contracts_shrink(base, lock, at));
    found
}

/// What `lock` dropped or broke of `base`'s contract baselines. A
/// contract's major is in its file name, not the schema's: a schema
/// bump licenses no contract break, so this holds across majors too.
pub(super) fn contracts_shrink(base: &Snapshot, lock: &Snapshot, at: &str) -> Vec<String> {
    let mut found = Vec::new();
    let lost = |what: String| {
        format!(
            "{what}, against the baseline the lock at {at} records: a contract only grows within its own major, whatever the schema's"
        )
    };
    for (file, schema) in &base.contracts {
        match lock.contracts.get(file) {
            None => found.push(lost(format!("the lock drops the baseline of {file}"))),
            Some(now) => {
                for change in jsonschema::breaking(schema, now) {
                    found.push(lost(format!("the lock's baseline of {file} {change}")));
                }
            }
        }
    }
    found
}
