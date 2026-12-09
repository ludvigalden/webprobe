//! The structural comparison of a JSON Schema contract with its
//! baseline. Within a contract's major, the schema may only grow: an
//! annotation may change, a new `$defs` entry may appear, an `enum` may
//! gain members at its end, and a new optional property may appear
//! where the old schema left that key open. Additivity means "unknown
//! keys a reader ignores": a document using the new key was valid
//! before, so neither a validator nor a reader of the old major breaks. Every other
//! difference is reported as breaking, including the ones this module
//! cannot classify, since a change nobody classified is not known to be
//! safe.

use std::collections::BTreeSet;

use regex::Regex;
use serde_json::{Map, Value};

/// Keywords that describe a schema without constraining it.
const ANNOTATIONS: [&str; 5] = ["title", "description", "$comment", "examples", "deprecated"];
/// Keywords whose value is one subschema.
const SUBSCHEMA: [&str; 10] = [
    "items",
    "not",
    "if",
    "then",
    "else",
    "contains",
    "propertyNames",
    "unevaluatedProperties",
    "unevaluatedItems",
    "additionalItems",
];
/// Keywords whose value is a list of subschemas.
const SUBSCHEMA_LISTS: [&str; 4] = ["allOf", "anyOf", "oneOf", "prefixItems"];
/// Bounds that tighten as they grow.
const LOWER_BOUNDS: [&str; 6] = [
    "minimum",
    "exclusiveMinimum",
    "minLength",
    "minItems",
    "minProperties",
    "minContains",
];
/// Bounds that tighten as they shrink.
const UPPER_BOUNDS: [&str; 6] = [
    "maximum",
    "exclusiveMaximum",
    "maxLength",
    "maxItems",
    "maxProperties",
    "maxContains",
];

/// Every breaking difference between `baseline` and `current`, each
/// naming the JSON pointer it was found at.
pub(crate) fn breaking(baseline: &Value, current: &Value) -> Vec<String> {
    let mut found = Vec::new();
    let referenced = references(baseline);
    schema(baseline, current, "#", &referenced, &mut found);
    found
}

fn schema(
    old: &Value,
    new: &Value,
    at: &str,
    referenced: &BTreeSet<String>,
    found: &mut Vec<String>,
) {
    let (Value::Object(old), Value::Object(new)) = (old, new) else {
        if old != new {
            found.push(format!("{at}: the schema changed from {old} to {new}"));
        }
        return;
    };
    let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for key in keys {
        let key = key.as_str();
        if ANNOTATIONS.contains(&key) {
            continue;
        }
        let (was, is) = (old.get(key), new.get(key));
        match key {
            "properties" => {
                named(old, new, key, at, "property", referenced, found);
                added_properties(old, new, at, found);
            }
            "patternProperties" => {
                named(old, new, key, at, "pattern", referenced, found);
                added_patterns(old, new, at, found);
            }
            "$defs" | "definitions" => named(old, new, key, at, "definition", referenced, found),
            "required" => required(was, is, at, found),
            "enum" => enumeration(was, is, at, found),
            "type" => types(was, is, at, found),
            "additionalProperties" => additional(was, is, at, referenced, found),
            _ if SUBSCHEMA.contains(&key) => match (was, is) {
                (Some(was), Some(is)) => schema(was, is, &format!("{at}/{key}"), referenced, found),
                _ => keyword(key, was, is, at, found),
            },
            _ if SUBSCHEMA_LISTS.contains(&key) => match (was, is) {
                (Some(Value::Array(was)), Some(Value::Array(is))) if was.len() == is.len() => {
                    for (index, (was, is)) in was.iter().zip(is).enumerate() {
                        schema(was, is, &format!("{at}/{key}/{index}"), referenced, found);
                    }
                }
                _ => keyword(key, was, is, at, found),
            },
            _ => keyword(key, was, is, at, found),
        }
    }
}

/// `properties`, `patternProperties` or `$defs`: an entry is never
/// removed, and a kept entry is compared in turn. Whether a new
/// property or pattern may be added is [`added_properties`]' and
/// [`added_patterns`]' question.
fn named(
    old: &Map<String, Value>,
    new: &Map<String, Value>,
    key: &str,
    at: &str,
    what: &str,
    referenced: &BTreeSet<String>,
    found: &mut Vec<String>,
) {
    if [old.get(key), new.get(key)]
        .iter()
        .any(|value| value.is_some_and(|value| !value.is_object()))
    {
        keyword(key, old.get(key), new.get(key), at, found);
        return;
    }
    let empty = Map::new();
    let was = old.get(key).and_then(Value::as_object).unwrap_or(&empty);
    let is = new.get(key).and_then(Value::as_object).unwrap_or(&empty);
    for (name, was) in was {
        let pointer = format!("{at}/{key}/{name}");
        match is.get(name) {
            Some(is) => schema(was, is, &pointer, referenced, found),
            None if what == "definition" && referenced.contains(&pointer) => {
                found.push(format!("{pointer}: a referenced definition was removed"));
            }
            None => found.push(format!("{pointer}: the {what} `{name}` was removed")),
        }
    }
}

/// A new property is additive only where the old schema let any value
/// through under that name: a reader ignores an unknown key. Under a
/// pattern of the old schema that matches the name, its schema must be
/// that pattern's; otherwise under the old `additionalProperties`: open
/// (absent or `true`) admits it, `false` refused every document that
/// used it, and a schema admits it only as that same schema.
fn added_properties(
    old: &Map<String, Value>,
    new: &Map<String, Value>,
    at: &str,
    found: &mut Vec<String>,
) {
    let empty = Map::new();
    let was = old
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let is = new
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let patterns = old
        .get("patternProperties")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    for (name, schema) in is {
        if was.contains_key(name) {
            continue;
        }
        let pointer = format!("{at}/properties/{name}");
        let mut matched = false;
        for (pattern, governing) in patterns {
            match Regex::new(pattern) {
                Ok(regex) if regex.is_match(name) => {
                    matched = true;
                    if governing != schema {
                        found.push(format!(
                            "{pointer}: a new property under the pattern `{pattern}` with a schema other than the pattern's"
                        ));
                    }
                }
                Ok(_) => {}
                Err(_) => {
                    matched = true;
                    found.push(format!(
                        "{pointer}: a new property beside the pattern `{pattern}`, which cannot be read to tell whether it applies"
                    ));
                }
            }
        }
        if !matched {
            under_additional(old, schema, &pointer, "property", found);
        }
    }
}

/// A new pattern is additive only where an unknown key was open before
/// (as for a property) and it constrains no property the old schema
/// named.
fn added_patterns(
    old: &Map<String, Value>,
    new: &Map<String, Value>,
    at: &str,
    found: &mut Vec<String>,
) {
    let empty = Map::new();
    let was = old
        .get("patternProperties")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let is = new
        .get("patternProperties")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let named = old
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    for (pattern, schema) in is {
        if was.contains_key(pattern) {
            continue;
        }
        let pointer = format!("{at}/patternProperties/{pattern}");
        match Regex::new(pattern) {
            Ok(regex) => {
                for name in named.keys().filter(|name| regex.is_match(name)) {
                    found.push(format!(
                        "{pointer}: a new pattern that also constrains the property `{name}`"
                    ));
                }
            }
            Err(_) => found.push(format!("{pointer}: a new pattern that cannot be read")),
        }
        under_additional(old, schema, &pointer, "pattern", found);
    }
}

/// A new name under the old object's `additionalProperties` and
/// `unevaluatedProperties`.
fn under_additional(
    old: &Map<String, Value>,
    schema: &Value,
    pointer: &str,
    what: &str,
    found: &mut Vec<String>,
) {
    // Either keyword closes the key to an unknown name: a document using
    // it was refused under `false`, or held to that one schema.
    for keyword in ["additionalProperties", "unevaluatedProperties"] {
        match old.get(keyword) {
            None | Some(Value::Bool(true)) => {}
            Some(Value::Bool(false)) => found.push(format!(
                "{pointer}: a new {what} where {keyword} is false, so a document using it was refused before"
            )),
            Some(closing) if closing == schema => {}
            Some(_) => found.push(format!(
                "{pointer}: a new {what} whose schema differs from {keyword}, which held for it before"
            )),
        }
    }
}

fn required(was: Option<&Value>, is: Option<&Value>, at: &str, found: &mut Vec<String>) {
    let names = |value: Option<&Value>| -> Option<BTreeSet<String>> {
        match value {
            None => Some(BTreeSet::new()),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| item.as_str().map(str::to_owned))
                .collect(),
            Some(_) => None,
        }
    };
    let (Some(was), Some(is)) = (names(was), names(is)) else {
        found.push(format!("{at}/required: is not a list of names"));
        return;
    };
    for name in is.difference(&was) {
        found.push(format!("{at}/required: `{name}` is newly required"));
    }
    for name in was.difference(&is) {
        found.push(format!("{at}/required: `{name}` is no longer required"));
    }
}

/// An enum may gain members at its end, and nothing else.
fn enumeration(was: Option<&Value>, is: Option<&Value>, at: &str, found: &mut Vec<String>) {
    match (was, is) {
        (Some(Value::Array(was)), Some(Value::Array(is))) => {
            if is.len() >= was.len() && is[..was.len()] == was[..] {
                return;
            }
            let removed: Vec<String> = was
                .iter()
                .filter(|member| !is.contains(member))
                .map(Value::to_string)
                .collect();
            if removed.is_empty() {
                found.push(format!(
                    "{at}/enum: members were inserted or reordered, not added at the end"
                ));
            } else {
                found.push(format!(
                    "{at}/enum: the members {} were removed",
                    removed.join(", ")
                ));
            }
        }
        _ => keyword("enum", was, is, at, found),
    }
}

fn types(was: Option<&Value>, is: Option<&Value>, at: &str, found: &mut Vec<String>) {
    let set = |value: Option<&Value>| -> Option<BTreeSet<String>> {
        match value {
            Some(Value::String(one)) => Some(BTreeSet::from([one.clone()])),
            Some(Value::Array(many)) => many
                .iter()
                .map(|item| item.as_str().map(str::to_owned))
                .collect(),
            _ => None,
        }
    };
    let (Some(old), Some(new)) = (set(was), set(is)) else {
        keyword("type", was, is, at, found);
        return;
    };
    if old == new {
        return;
    }
    let list = |set: &BTreeSet<String>| set.iter().cloned().collect::<Vec<_>>().join(", ");
    if new.is_subset(&old) {
        found.push(format!(
            "{at}/type: narrowed from [{}] to [{}]",
            list(&old),
            list(&new)
        ));
    } else {
        found.push(format!(
            "{at}/type: changed from [{}] to [{}]",
            list(&old),
            list(&new)
        ));
    }
}

fn additional(
    was: Option<&Value>,
    is: Option<&Value>,
    at: &str,
    referenced: &BTreeSet<String>,
    found: &mut Vec<String>,
) {
    let open = |value: Option<&Value>| matches!(value, None | Some(Value::Bool(true)));
    match (was, is) {
        (_, Some(Value::Bool(false))) if open(was) => {
            found.push(format!("{at}/additionalProperties: tightened to false"))
        }
        (Some(was @ Value::Object(_)), Some(is @ Value::Object(_))) => schema(
            was,
            is,
            &format!("{at}/additionalProperties"),
            referenced,
            found,
        ),
        _ if open(was) && open(is) => {}
        _ => keyword("additionalProperties", was, is, at, found),
    }
}

/// Any other keyword: equal, or breaking. A bound says which way it
/// moved.
fn keyword(key: &str, was: Option<&Value>, is: Option<&Value>, at: &str, found: &mut Vec<String>) {
    match (was, is) {
        (Some(was), Some(is)) if was == is => {}
        (None, None) => {}
        (None, Some(is)) => found.push(format!("{at}/{key}: added as {is}")),
        (Some(was), None) => found.push(format!("{at}/{key}: removed (was {was})")),
        (Some(was), Some(is)) => {
            let direction = match (was.as_f64(), is.as_f64()) {
                (Some(old), Some(new)) if LOWER_BOUNDS.contains(&key) => {
                    if new > old {
                        "tightened"
                    } else {
                        "loosened"
                    }
                }
                (Some(old), Some(new)) if UPPER_BOUNDS.contains(&key) => {
                    if new < old {
                        "tightened"
                    } else {
                        "loosened"
                    }
                }
                _ => "changed",
            };
            found.push(format!("{at}/{key}: {direction} from {was} to {is}"));
        }
    }
}

/// The local pointers `$ref` names anywhere in the document.
fn references(document: &Value) -> BTreeSet<String> {
    fn walk(value: &Value, found: &mut BTreeSet<String>) {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    match (key.as_str(), value) {
                        ("$ref", Value::String(target)) if target.starts_with('#') => {
                            found.insert(target.clone());
                        }
                        _ => walk(value, found),
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|item| walk(item, found)),
            _ => {}
        }
    }
    let mut found = BTreeSet::new();
    walk(document, &mut found);
    found
}
