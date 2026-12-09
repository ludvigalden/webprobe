//! The structural comparison of a JSON Schema contract with its
//! baseline. Within a contract's major, the schema may only grow: an
//! annotation may change, a new `$defs` entry may appear, an `enum` may
//! gain members at its end, a new optional property may appear where
//! the old schema left that key open, an `anyOf` may gain branches at
//! its end, and so may a `oneOf` whose branches a discriminator tells
//! apart (see [`entries`]). Additivity means that every document valid
//! under the baseline stays valid and a reader of the old major can
//! ignore what is new. Each widening above widens only the subschema it
//! is made in, so it is additive only where that widens the document:
//! not in a non-monotone place ([`non_monotone`]): under `not` or `if`,
//! in a `contains` beside `maxContains`, in a branch of a `oneOf` no
//! discriminator tells apart, or in a definition a `$ref` from any of
//! those reaches. Every other difference is reported as breaking,
//! including the ones this module cannot classify, since a change
//! nobody classified is not known to be safe.

use std::collections::{BTreeMap, BTreeSet};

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
    let opaque = embedded_resource(baseline) || embedded_resource(current);
    let cx = Context {
        referenced: references(baseline),
        old: baseline,
        new: current,
        opaque,
        non_monotone: NonMonotone::of(&[baseline, current], opaque),
    };
    schema(baseline, current, "#", &cx, &mut found);
    found
}

/// What the comparison reads beside the two subschemas it compares.
struct Context<'a> {
    /// The local pointers `$ref` names in the baseline.
    referenced: BTreeSet<String>,
    /// The two whole documents, in which a branch's `$ref` resolves.
    old: &'a Value,
    new: &'a Value,
    /// Whether either document embeds a resource (`$id` below its
    /// root), so that a `#/…` `$ref` is not known to resolve against
    /// the document and is not followed.
    opaque: bool,
    /// Where a wider subschema need not widen the document.
    non_monotone: NonMonotone,
}

fn schema(old: &Value, new: &Value, at: &str, cx: &Context, found: &mut Vec<String>) {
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
                named(old, new, key, at, "property", cx, found);
                added_properties(old, new, at, cx, found);
            }
            "patternProperties" => {
                named(old, new, key, at, "pattern", cx, found);
                added_patterns(old, new, at, cx, found);
            }
            "$defs" | "definitions" => named(old, new, key, at, "definition", cx, found),
            "required" => required(was, is, at, found),
            "enum" => enumeration(was, is, at, cx, found),
            "type" => types(was, is, at, found),
            "additionalProperties" => additional(was, is, at, cx, found),
            _ if SUBSCHEMA.contains(&key) => match (was, is) {
                (Some(was), Some(is)) => schema(was, is, &format!("{at}/{key}"), cx, found),
                _ => keyword(key, was, is, at, found),
            },
            _ if SUBSCHEMA_LISTS.contains(&key) => match (was, is) {
                (Some(Value::Array(was)), Some(Value::Array(is))) => {
                    entries(key, was, is, at, cx, found);
                }
                _ => keyword(key, was, is, at, found),
            },
            _ => keyword(key, was, is, at, found),
        }
    }
}

/// A list of subschemas (`allOf`, `anyOf`, `oneOf`, `prefixItems`). The
/// entries both lists hold are compared pairwise, by position, so an
/// entry inserted before another, or a reorder, is found there. No
/// entry may be removed. New entries may follow the old ones only where
/// every document valid before stays valid:
///
/// - `anyOf`: a document valid before matched an old branch, which it
///   still matches (pairwise, unchanged or additively changed); a new
///   branch only admits more, so the `anyOf` widens. Additive in a
///   monotone place.
/// - `oneOf`: a document valid before matched exactly one old branch,
///   and must not also match a new one. That is undecidable in general,
///   so it is shown only by a discriminator, [`told_apart`]; without one
///   the growth is breaking.
/// - `allOf` narrows as it grows, and a new `prefixItems` entry
///   constrains a position the old list left to `items`: breaking.
///
/// In a non-monotone place ([`non_monotone`]) a wider subschema need
/// not widen the document, so there growth is breaking whatever the
/// keyword.
fn entries(
    key: &str,
    was: &[Value],
    is: &[Value],
    at: &str,
    cx: &Context,
    found: &mut Vec<String>,
) {
    for (index, (was, is)) in was.iter().zip(is).enumerate() {
        schema(was, is, &format!("{at}/{key}/{index}"), cx, found);
    }
    let pointer = format!("{at}/{key}");
    let (old, new) = (was.len(), is.len());
    if new < old {
        found.push(format!(
            "{pointer}: went from {old} to {new} entries, so an entry was removed"
        ));
        return;
    }
    if new == old {
        return;
    }
    match key {
        "anyOf" | "oneOf" => {
            if let Some(why) = non_monotone(at, cx) {
                found.push(format!(
                    "{pointer}: went from {old} to {new} branches {why}"
                ));
                return;
            }
        }
        _ => {}
    }
    match key {
        "anyOf" => {}
        "oneOf" => {
            if told_apart(was, is, cx).is_none() {
                found.push(format!(
                    "{pointer}: went from {old} to {new} branches, but no property tells every branch apart (each branch an object schema that requires it and pins it with a `const` string, the new strings distinct from the old), so a document valid before may match a new branch too"
                ));
            }
        }
        _ => found.push(format!(
            "{pointer}: went from {old} to {new} entries; only an `anyOf`, or a `oneOf` told apart by a discriminator, may grow at its end"
        )),
    }
}

/// The discriminator of a `oneOf` that grew from `was` to `is`: a
/// property every branch, old and new, in the old document and in the
/// new, requires in an object schema and pins with a `const` string;
/// the strings of `is` are distinct, and the old branches keep theirs.
/// A document valid before matched one old branch, so it is an object
/// whose property holds that branch's string; every other branch of
/// `is` pins another string, so it matches none of them, the new ones
/// included.
fn told_apart(was: &[Value], is: &[Value], cx: &Context) -> Option<String> {
    if is.len() < was.len() {
        return None;
    }
    let old: Vec<Pins> = was
        .iter()
        .map(|branch| Pins::of(cx.old, branch, cx.opaque))
        .collect();
    let new: Vec<Pins> = is
        .iter()
        .map(|branch| Pins::of(cx.new, branch, cx.opaque))
        .collect();
    let first = new.first()?;
    first.consts.keys().find_map(|property| {
        let old: Vec<&str> = old
            .iter()
            .map(|pins| pins.pinned(property))
            .collect::<Option<_>>()?;
        let new: Vec<&str> = new
            .iter()
            .map(|pins| pins.pinned(property))
            .collect::<Option<_>>()?;
        let distinct = new.iter().collect::<BTreeSet<_>>().len() == new.len();
        (distinct && new[..old.len()] == old[..]).then(|| property.clone())
    })
}

/// What a branch pins, read from it and from the local `$ref` chain it
/// names (all of which apply together; the chain is not followed in a
/// document that embeds a resource): whether it admits only objects,
/// the properties it requires, and the `const` string each property's
/// schema holds (`None` where it holds another value, or two).
#[derive(Default)]
struct Pins {
    object: bool,
    required: BTreeSet<String>,
    consts: BTreeMap<String, Option<String>>,
}

impl Pins {
    fn of(document: &Value, branch: &Value, opaque: bool) -> Pins {
        let mut pins = Pins::default();
        let mut next = Some(branch);
        // A `$ref` cycle is cut off; what was read so far still holds.
        for _ in 0..32 {
            let Some(Value::Object(map)) = next else {
                break;
            };
            match map.get("type") {
                Some(Value::String(one)) if one == "object" => pins.object = true,
                Some(Value::Array(many))
                    if !many.is_empty() && many.iter().all(|one| one == "object") =>
                {
                    pins.object = true
                }
                _ => {}
            }
            if let Some(Value::Array(names)) = map.get("required") {
                pins.required
                    .extend(names.iter().filter_map(Value::as_str).map(str::to_owned));
            }
            if let Some(Value::Object(properties)) = map.get("properties") {
                for (name, schema) in properties {
                    let Some(value) = schema.get("const") else {
                        continue;
                    };
                    let value = value.as_str().map(str::to_owned);
                    pins.consts
                        .entry(name.clone())
                        .and_modify(|held| {
                            if *held != value {
                                *held = None;
                            }
                        })
                        .or_insert(value);
                }
            }
            if opaque {
                break;
            }
            next = map
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(local_pointer)
                .and_then(|segments| resolve(document, &segments));
        }
        pins
    }

    /// The string the branch pins `property` to, if it pins it.
    fn pinned(&self, property: &str) -> Option<&str> {
        if !self.object || !self.required.contains(property) {
            return None;
        }
        self.consts.get(property)?.as_deref()
    }
}

/// Why a place is non-monotone: a wider subschema there need not widen
/// the document.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Reason {
    /// Under `not` or `if`, or the `contains` of an array schema that
    /// also bounds it with `maxContains`: widening there may refuse a
    /// document it accepted. The keyword names it.
    Inverted(&'static str),
    /// In a branch of the `oneOf` at these segments: widening the branch
    /// may let a document that matched another branch match it too.
    /// That cannot happen when the `oneOf` is told apart by a
    /// discriminator in both documents ([`told_apart`]).
    Branch(Vec<String>),
}

/// The non-monotone places of both documents, each with why: the
/// subschemas under `not`, `if`, every `oneOf` branch and every
/// `contains` beside a `maxContains`, and every definition a `$ref`
/// from such a place reaches, directly or through other definitions,
/// with the same reasons. A `$ref` from there that is not a local
/// pointer (an anchor, another document), or any `$ref` in a document
/// with an embedded resource, could reach anything, so it covers the
/// whole document.
#[derive(Default)]
struct NonMonotone {
    everywhere: bool,
    roots: BTreeMap<String, BTreeSet<Reason>>,
}

impl NonMonotone {
    fn of(documents: &[&Value], opaque: bool) -> NonMonotone {
        let mut places = NonMonotone::default();
        let mut pending = Vec::new();
        for document in documents {
            places.walk(document, &[], &BTreeSet::new(), opaque, &mut pending);
        }
        let mut seen = BTreeSet::new();
        while let Some((segments, reasons)) = pending.pop() {
            if !seen.insert((segments.clone(), reasons.clone())) {
                continue;
            }
            places
                .roots
                .entry(pointer(&segments))
                .or_default()
                .extend(reasons.iter().cloned());
            for document in documents {
                if let Some(target) = resolve(document, &segments) {
                    places.walk(target, &segments, &reasons, opaque, &mut pending);
                }
            }
        }
        places
    }

    /// Walk a schema at `at`, keyword by keyword (so that a property
    /// named `not` is not taken for the keyword), under `reasons`.
    fn walk(
        &mut self,
        value: &Value,
        at: &[String],
        reasons: &BTreeSet<Reason>,
        opaque: bool,
        pending: &mut Vec<(Vec<String>, BTreeSet<Reason>)>,
    ) {
        let Value::Object(map) = value else {
            return;
        };
        for (key, child) in map {
            let here: Vec<String> = at.iter().cloned().chain([key.clone()]).collect();
            match key.as_str() {
                "$ref" | "$dynamicRef" if !reasons.is_empty() => {
                    match child.as_str().and_then(local_pointer) {
                        Some(segments) if !opaque => pending.push((segments, reasons.clone())),
                        _ => self.everywhere = true,
                    }
                }
                "not" | "if" => {
                    let keyword = if key == "not" { "not" } else { "if" };
                    self.enter(
                        child,
                        here,
                        reasons,
                        Reason::Inverted(keyword),
                        opaque,
                        pending,
                    );
                }
                "contains" if map.contains_key("maxContains") => self.enter(
                    child,
                    here,
                    reasons,
                    Reason::Inverted("contains"),
                    opaque,
                    pending,
                ),
                "oneOf" => {
                    if let Value::Array(items) = child {
                        for (index, item) in items.iter().enumerate() {
                            let branch = here.iter().cloned().chain([index.to_string()]).collect();
                            let reason = Reason::Branch(here.clone());
                            self.enter(item, branch, reasons, reason, opaque, pending);
                        }
                    }
                }
                "properties" | "patternProperties" | "$defs" | "definitions"
                | "dependentSchemas" => {
                    if let Value::Object(named) = child {
                        for (name, schema) in named {
                            let there: Vec<String> =
                                here.iter().cloned().chain([name.clone()]).collect();
                            self.walk(schema, &there, reasons, opaque, pending);
                        }
                    }
                }
                "additionalProperties" | "contentSchema" => {
                    self.walk(child, &here, reasons, opaque, pending)
                }
                _ if SUBSCHEMA.contains(&key.as_str()) => {
                    self.walk(child, &here, reasons, opaque, pending)
                }
                _ if SUBSCHEMA_LISTS.contains(&key.as_str()) => {
                    if let Value::Array(items) = child {
                        for (index, item) in items.iter().enumerate() {
                            let there: Vec<String> =
                                here.iter().cloned().chain([index.to_string()]).collect();
                            self.walk(item, &there, reasons, opaque, pending);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Record `at` as a root for `reason` and walk it under that reason
    /// beside the enclosing ones.
    fn enter(
        &mut self,
        value: &Value,
        at: Vec<String>,
        reasons: &BTreeSet<Reason>,
        reason: Reason,
        opaque: bool,
        pending: &mut Vec<(Vec<String>, BTreeSet<Reason>)>,
    ) {
        self.roots
            .entry(pointer(&at))
            .or_default()
            .insert(reason.clone());
        // A set: a `$ref` cycle back into the same `oneOf` adds no
        // reason, so the reasons a place is walked under stay finite.
        let mut inner = reasons.clone();
        inner.insert(reason);
        self.walk(value, &at, &inner, opaque, pending);
    }
}

/// Why widening the schema at `at` may refuse a document valid before:
/// `None` where it is monotone, or only under `oneOf`s a discriminator
/// tells apart in both documents.
fn non_monotone(at: &str, cx: &Context) -> Option<String> {
    let places = &cx.non_monotone;
    if places.everywhere {
        return Some(
            "where a `$ref` from a non-monotone place cannot be followed, so any place may be one"
                .to_owned(),
        );
    }
    let covering = places
        .roots
        .iter()
        .filter(|(root, _)| at == root.as_str() || at.starts_with(&format!("{root}/")));
    for (root, reasons) in covering {
        for reason in reasons {
            match reason {
                Reason::Inverted(keyword) => {
                    return Some(format!(
                        "under `{keyword}` ({root} is its subschema, or a definition a `$ref` from there reaches), where a wider subschema does not widen the document"
                    ));
                }
                Reason::Branch(list) => {
                    let lists = (resolve(cx.old, list), resolve(cx.new, list));
                    let told = match lists {
                        (Some(Value::Array(was)), Some(Value::Array(is))) => {
                            told_apart(was, is, cx).is_some()
                        }
                        _ => false,
                    };
                    if !told {
                        return Some(format!(
                            "in a branch of the `oneOf` at {} ({root} is the branch, or a definition a `$ref` from it reaches) that no discriminator tells apart, so a document that matched another branch may match this one too",
                            pointer(list)
                        ));
                    }
                }
            }
        }
    }
    None
}

/// Whether a subschema below the root carries `$id`: an embedded
/// resource, against which a `#/…` `$ref` inside it resolves, not
/// against the document. Any value is searched, so an `$id` key inside
/// a `const` counts too; that only makes the check stricter.
fn embedded_resource(document: &Value) -> bool {
    fn below(value: &Value) -> bool {
        match value {
            Value::Object(map) => map.iter().any(|(key, value)| key == "$id" || below(value)),
            Value::Array(items) => items.iter().any(below),
            _ => false,
        }
    }
    match document {
        Value::Object(map) => map.values().any(below),
        Value::Array(items) => items.iter().any(below),
        _ => false,
    }
}

/// The segments of a local JSON pointer `$ref` (`#` or `#/…`), unescaped;
/// `None` for anything else, a percent-escaped pointer included.
fn local_pointer(target: &str) -> Option<Vec<String>> {
    let rest = target.strip_prefix('#')?;
    if rest.is_empty() {
        return Some(Vec::new());
    }
    let rest = rest.strip_prefix('/')?;
    if rest.contains('%') {
        return None;
    }
    Some(
        rest.split('/')
            .map(|segment| segment.replace("~1", "/").replace("~0", "~"))
            .collect(),
    )
}

/// The value at `segments` in `document`.
fn resolve<'a>(document: &'a Value, segments: &[String]) -> Option<&'a Value> {
    segments
        .iter()
        .try_fold(document, |value, segment| match value {
            Value::Object(map) => map.get(segment),
            Value::Array(items) => items.get(segment.parse::<usize>().ok()?),
            _ => None,
        })
}

/// The pointer the comparison names a place by: `#`, then each segment
/// as it is, unescaped.
fn pointer(segments: &[String]) -> String {
    segments
        .iter()
        .fold(String::from("#"), |at, segment| format!("{at}/{segment}"))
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
    cx: &Context,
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
            Some(is) => schema(was, is, &pointer, cx, found),
            None if what == "definition" && cx.referenced.contains(&pointer) => {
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
    cx: &Context,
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
        if let Some(why) = non_monotone(at, cx) {
            found.push(format!("{pointer}: a new property {why}"));
            continue;
        }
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
    cx: &Context,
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
        if let Some(why) = non_monotone(at, cx) {
            found.push(format!("{pointer}: a new pattern {why}"));
            continue;
        }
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

/// An enum may gain members at its end, and nothing else, and only in
/// a monotone place.
fn enumeration(
    was: Option<&Value>,
    is: Option<&Value>,
    at: &str,
    cx: &Context,
    found: &mut Vec<String>,
) {
    match (was, is) {
        (Some(Value::Array(was)), Some(Value::Array(is))) => {
            if is.len() >= was.len() && is[..was.len()] == was[..] {
                if is.len() > was.len() {
                    if let Some(why) = non_monotone(at, cx) {
                        found.push(format!("{at}/enum: members were added {why}"));
                    }
                }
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
    cx: &Context,
    found: &mut Vec<String>,
) {
    let open = |value: Option<&Value>| matches!(value, None | Some(Value::Bool(true)));
    match (was, is) {
        (_, Some(Value::Bool(false))) if open(was) => {
            found.push(format!("{at}/additionalProperties: tightened to false"))
        }
        (Some(was @ Value::Object(_)), Some(is @ Value::Object(_))) => {
            schema(was, is, &format!("{at}/additionalProperties"), cx, found)
        }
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
