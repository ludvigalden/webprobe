//! The harness's JSON Schema validator: the committed contracts under
//! `contracts/` against documents and wire lines. The harnesses hold no
//! JSON Schema library: this reads the draft 2020-12 keywords the
//! committed schemas use and fails on any other it meets, so a keyword
//! added to a schema is a keyword the validator must learn first. The
//! drive harness includes this file as its own module, so both suites
//! judge with one validator.
//!
//! A `$ref` resolves within its document (`#/…`) or to another loaded
//! schema by its `$id` (relative to the referring document's `$id`).
//! `const` and `enum` compare numbers by value, and `integer` admits a
//! number with no fraction, as the draft defines them.
//!
//! The validator fails closed. Loading a schema walks every subschema
//! once, including `$defs` nothing refers to and `then` and `else`
//! branches no value takes. The walk checks each keyword against the
//! list this validator reads and each keyword's value against the shape
//! the draft gives it, and resolves every `$ref`. A schema with a
//! fault is refused there, before it judges anything. Without that
//! walk, a fault after the first refusal, in an `anyOf` branch after
//! the one that matched, or in a branch no value took would never be
//! examined. The judge can then assume a well-formed schema. It still
//! reports a fault it meets as [`Fault::Broken`], never as a verdict.

use std::fs;
use std::path::Path;

use regex::Regex;
use serde_json::Value;

/// Keywords that annotate and never judge. `then` and `else` are read
/// by `if`.
const ANNOTATIONS: [&str; 9] = [
    "$schema",
    "$id",
    "title",
    "description",
    "$comment",
    "$defs",
    "examples",
    "then",
    "else",
];

/// The type names the draft defines.
const TYPES: [&str; 7] = [
    "object", "array", "string", "number", "integer", "boolean", "null",
];

/// Where and why a value breaks a schema.
#[derive(Clone, Debug)]
pub(crate) struct Refusal {
    /// The instance path, `$` for the value itself.
    at: String,
    /// The keyword that refused it (with the name a `required` lacks,
    /// which the schema gives).
    keyword: String,
    /// What the keyword found, which may quote the value.
    detail: String,
}

impl Refusal {
    /// The instance path and the keyword alone, never the value: what
    /// a report that may be read beside a secret shows.
    pub(crate) fn brief(&self) -> String {
        format!("{}: {}", self.at, self.keyword)
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.at, self.detail)
    }
}

/// Why a value did not validate.
#[derive(Debug)]
pub(crate) enum Fault {
    /// The value breaks the schema: the first place it does.
    Refused(Refusal),
    /// The schema could not be applied: no verdict on the value.
    Broken(String),
}

impl Fault {
    /// As [`Refusal::brief`]; a broken schema's reason names only the
    /// schema.
    pub(crate) fn brief(&self) -> String {
        match self {
            Self::Refused(refusal) => refusal.brief(),
            Self::Broken(_) => self.to_string(),
        }
    }
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Broken(why) => write!(f, "the schema cannot be applied: {why}"),
        }
    }
}

impl From<Fault> for String {
    fn from(fault: Fault) -> Self {
        fault.to_string()
    }
}

fn refused(at: &str, keyword: &str, detail: String) -> Fault {
    Fault::Refused(Refusal {
        at: at.to_owned(),
        keyword: keyword.to_owned(),
        detail,
    })
}

fn broken(why: String) -> Fault {
    Fault::Broken(why)
}

/// Every schema of a contracts directory, by `$id`.
pub(crate) struct Registry {
    docs: Vec<Value>,
}

impl Registry {
    /// Read every `*.schema.json` in `dir`.
    pub(crate) fn load(dir: &Path) -> Result<Self, String> {
        let entries = fs::read_dir(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
        let mut paths: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".schema.json"))
            })
            .collect();
        paths.sort();
        let mut docs = Vec::new();
        for path in paths {
            let text = fs::read_to_string(&path)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            let doc: Value = serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            docs.push(doc);
        }
        Self::of(docs)
    }

    /// A registry over schemas already parsed, each naming its `$id`,
    /// each walked whole and refused on its first fault.
    pub(crate) fn of(docs: Vec<Value>) -> Result<Self, String> {
        let registry = Self { docs };
        let mut faults = Vec::new();
        for doc in &registry.docs {
            let Some(id) = doc.get("$id").and_then(Value::as_str) else {
                return Err("a schema names no $id".to_owned());
            };
            registry.lint(doc, doc, "", &mut faults);
            if let Some(first) = faults.first() {
                return Err(format!("{id}#{first}"));
            }
        }
        Ok(registry)
    }

    /// The schema whose `$id` ends in `/<file>`.
    pub(crate) fn schema(&self, file: &str) -> Result<&Value, String> {
        let suffix = format!("/{file}");
        self.docs
            .iter()
            .find(|doc| {
                doc.get("$id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id.ends_with(&suffix))
            })
            .ok_or_else(|| format!("no loaded schema has the $id …/{file}"))
    }

    /// Whether `value` meets the subschema of `file` at the JSON
    /// pointer `at` (`""` for the whole schema), or the first place it
    /// does not, or why the schema could not be applied.
    pub(crate) fn validate(&self, file: &str, at: &str, value: &Value) -> Result<(), Fault> {
        let doc = self.schema(file).map_err(broken)?;
        let schema = doc
            .pointer(at)
            .ok_or_else(|| broken(format!("{file}#{at} resolves nowhere")))?;
        self.check(doc, schema, value, "$")
    }

    /// The `type` constants that the branches of the `oneOf` at `at` in
    /// `file` pin, each read through the branch's `$ref` chain: the
    /// event types a discriminated union such as `#/$defs/out` names.
    /// A line whose `type` is none of them is a later build's, which a
    /// reader skips rather than validates.
    pub(crate) fn pinned_types(&self, file: &str, at: &str) -> Result<Vec<String>, String> {
        let doc = self.schema(file)?;
        let branches = doc
            .pointer(&format!("{at}/oneOf"))
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{file}#{at} holds no oneOf"))?;
        let mut types = Vec::new();
        for (index, branch) in branches.iter().enumerate() {
            let mut here = branch;
            let pinned = loop {
                if let Some(name) = here
                    .pointer("/properties/type/const")
                    .and_then(Value::as_str)
                {
                    break Some(name);
                }
                match here
                    .get("$ref")
                    .and_then(Value::as_str)
                    .and_then(|reference| self.resolve(doc, reference))
                {
                    Some((_, next)) if !std::ptr::eq(next, here) => here = next,
                    _ => break None,
                }
            };
            let name = pinned.ok_or_else(|| format!("{file}#{at}/oneOf/{index} pins no `type`"))?;
            types.push(name.to_owned());
        }
        Ok(types)
    }

    fn resolve<'a>(&'a self, doc: &'a Value, reference: &str) -> Option<(&'a Value, &'a Value)> {
        let (uri, pointer) = reference.split_once('#').unwrap_or((reference, ""));
        let target = if uri.is_empty() {
            doc
        } else {
            let absolute = if uri.contains("://") {
                uri.to_owned()
            } else {
                let base = doc.get("$id").and_then(Value::as_str)?;
                let dir = &base[..base.rfind('/').map_or(0, |at| at + 1)];
                format!("{dir}{uri}")
            };
            self.docs
                .iter()
                .find(|doc| doc.get("$id").and_then(Value::as_str) == Some(absolute.as_str()))?
        };
        Some((target, target.pointer(pointer)?))
    }

    /// Every fault of `schema` and of every subschema under it, each as
    /// `<schema pointer>: <fault>`.
    fn lint(&self, doc: &Value, schema: &Value, at: &str, faults: &mut Vec<String>) {
        let keywords = match schema {
            Value::Bool(_) => return,
            Value::Object(keywords) => keywords,
            _ => {
                faults.push(format!("{at}: a schema is an object or a boolean"));
                return;
            }
        };
        let mut fault = |keyword: &str, why: &str| faults.push(format!("{at}/{keyword}: {why}"));
        let mut subschemas: Vec<(String, &Value)> = Vec::new();
        for (keyword, rule) in keywords {
            let here = format!("{at}/{keyword}");
            match keyword.as_str() {
                "$schema" | "$id" | "$comment" | "title" | "description" => {
                    if !rule.is_string() {
                        fault(keyword, "is no string");
                    }
                }
                "examples" => {
                    if !rule.is_array() {
                        fault(keyword, "is no list");
                    }
                }
                "$defs" | "properties" => match rule.as_object() {
                    Some(map) => {
                        for (name, sub) in map {
                            subschemas.push((format!("{here}/{name}"), sub));
                        }
                    }
                    None => fault(keyword, "is no object of schemas"),
                },
                "$ref" => {
                    if rule
                        .as_str()
                        .and_then(|reference| self.resolve(doc, reference))
                        .is_none()
                    {
                        fault(keyword, &format!("{rule} resolves nowhere"));
                    }
                }
                "type" => {
                    let names: Option<Vec<&str>> = match rule {
                        Value::String(name) => Some(vec![name.as_str()]),
                        Value::Array(list) if !list.is_empty() => {
                            list.iter().map(Value::as_str).collect()
                        }
                        _ => None,
                    };
                    match names {
                        Some(names) if names.iter().all(|name| TYPES.contains(name)) => {}
                        _ => fault(keyword, &format!("{rule} names no draft type list")),
                    }
                }
                "const" => {}
                "enum" => {
                    if rule.as_array().is_none_or(Vec::is_empty) {
                        fault(keyword, "is no non-empty list");
                    }
                }
                "required" => {
                    if !rule
                        .as_array()
                        .is_some_and(|list| list.iter().all(Value::is_string))
                    {
                        fault(keyword, "is no list of names");
                    }
                }
                "additionalProperties" | "items" | "not" | "if" => {
                    subschemas.push((here, rule));
                }
                "then" | "else" => {
                    if !keywords.contains_key("if") {
                        fault(keyword, "stands without `if`, so nothing judges it");
                    }
                    subschemas.push((here, rule));
                }
                "minItems" | "maxItems" | "minLength" | "maxLength" => {
                    if rule.as_u64().is_none() {
                        fault(keyword, "is no whole number from 0");
                    }
                }
                "minimum" | "maximum" => {
                    if !rule.is_number() {
                        fault(keyword, "is no number");
                    }
                }
                "pattern" => match rule.as_str().map(Regex::new) {
                    Some(Ok(_)) => {}
                    Some(Err(error)) => fault(keyword, &format!("does not compile: {error}")),
                    None => fault(keyword, "is no string"),
                },
                "allOf" | "anyOf" | "oneOf" => match rule.as_array() {
                    Some(list) if !list.is_empty() => {
                        for (index, sub) in list.iter().enumerate() {
                            subschemas.push((format!("{here}/{index}"), sub));
                        }
                    }
                    _ => fault(keyword, "is no non-empty list of schemas"),
                },
                other => fault(other, "is a keyword this validator does not read"),
            }
        }
        for (path, sub) in subschemas {
            self.lint(doc, sub, &path, faults);
        }
    }

    /// Whether `branch` (through its `$ref`s) pins `properties.type`
    /// to the value's own `type`.
    fn names_type(&self, doc: &Value, branch: &Value, value: &Value) -> bool {
        let (mut doc, mut branch) = (doc, branch);
        for _ in 0..8 {
            if let Some(named) = branch.pointer("/properties/type/const") {
                return value.get("type") == Some(named);
            }
            match branch
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|reference| self.resolve(doc, reference))
            {
                Some((target, sub)) => (doc, branch) = (target, sub),
                None => return false,
            }
        }
        false
    }

    fn check(&self, doc: &Value, schema: &Value, value: &Value, at: &str) -> Result<(), Fault> {
        if let Value::Bool(allowed) = schema {
            return if *allowed {
                Ok(())
            } else {
                Err(refused(at, "false", "no value is allowed here".to_owned()))
            };
        }
        let Some(keywords) = schema.as_object() else {
            return Err(broken(format!("{at}: the schema is no object")));
        };
        for (keyword, rule) in keywords {
            match keyword.as_str() {
                key if ANNOTATIONS.contains(&key) => {}
                "$ref" => {
                    let (target, sub) = rule
                        .as_str()
                        .and_then(|reference| self.resolve(doc, reference))
                        .ok_or_else(|| broken(format!("{at}: $ref {rule} resolves nowhere")))?;
                    self.check(target, sub, value, at)?;
                }
                "type" => {
                    let names: Vec<&str> = match rule {
                        Value::String(name) => vec![name.as_str()],
                        Value::Array(list) => list.iter().filter_map(Value::as_str).collect(),
                        _ => {
                            return Err(broken(format!("{at}: type is neither a name nor a list")));
                        }
                    };
                    if let Some(unknown) = names.iter().find(|name| !TYPES.contains(name)) {
                        return Err(broken(format!("{at}: type names no type {unknown:?}")));
                    }
                    if !names.iter().any(|name| is_type(name, value)) {
                        return Err(refused(
                            at,
                            "type",
                            format!("not of type {}", names.join(" or ")),
                        ));
                    }
                }
                "const" => {
                    if !same(rule, value) {
                        return Err(refused(at, "const", format!("is not {rule}")));
                    }
                }
                "enum" => {
                    let list = rule
                        .as_array()
                        .ok_or_else(|| broken(format!("{at}: enum is no list")))?;
                    if !list.iter().any(|member| same(member, value)) {
                        return Err(refused(at, "enum", format!("{value} is none of {rule}")));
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
                                return Err(refused(
                                    at,
                                    &format!("required {name}"),
                                    format!("lacks `{name}`"),
                                ));
                            }
                        }
                    }
                }
                "properties" => {
                    if let (Some(object), Some(rules)) = (value.as_object(), rule.as_object()) {
                        for (name, rule) in rules {
                            if let Some(held) = object.get(name) {
                                self.check(doc, rule, held, &format!("{at}.{name}"))?;
                            }
                        }
                    }
                }
                "additionalProperties" => {
                    if let Some(object) = value.as_object() {
                        let named = keywords.get("properties").and_then(Value::as_object);
                        for (name, held) in object {
                            if named.is_some_and(|named| named.contains_key(name)) {
                                continue;
                            }
                            if rule == &Value::Bool(false) {
                                return Err(refused(
                                    at,
                                    "additionalProperties",
                                    format!("names the unknown key `{name}`"),
                                ));
                            }
                            self.check(doc, rule, held, &format!("{at}.{name}"))?;
                        }
                    }
                }
                "items" => {
                    if let Some(list) = value.as_array() {
                        for (index, held) in list.iter().enumerate() {
                            self.check(doc, rule, held, &format!("{at}[{index}]"))?;
                        }
                    }
                }
                "minItems" | "maxItems" => {
                    if let (Some(list), Some(bound)) = (value.as_array(), rule.as_u64()) {
                        let len = list.len() as u64;
                        if keyword == "minItems" && len < bound {
                            return Err(refused(at, keyword, format!("fewer than {bound} items")));
                        }
                        if keyword == "maxItems" && len > bound {
                            return Err(refused(at, keyword, format!("more than {bound} items")));
                        }
                    }
                }
                "pattern" => {
                    let pattern = rule
                        .as_str()
                        .ok_or_else(|| broken(format!("{at}: pattern is no string")))?;
                    let regex = Regex::new(pattern)
                        .map_err(|error| broken(format!("{at}: pattern: {error}")))?;
                    if let Some(text) = value.as_str()
                        && !regex.is_match(text)
                    {
                        return Err(refused(
                            at,
                            "pattern",
                            format!("{text:?} does not match {pattern}"),
                        ));
                    }
                }
                "minLength" | "maxLength" => {
                    if let (Some(text), Some(bound)) = (value.as_str(), rule.as_u64()) {
                        let len = text.chars().count() as u64;
                        if keyword == "minLength" && len < bound {
                            return Err(refused(at, keyword, format!("shorter than {bound}")));
                        }
                        if keyword == "maxLength" && len > bound {
                            return Err(refused(at, keyword, format!("longer than {bound}")));
                        }
                    }
                }
                "minimum" | "maximum" => {
                    if let (Some(number), Some(bound)) = (value.as_f64(), rule.as_f64()) {
                        if keyword == "minimum" && number < bound {
                            return Err(refused(at, keyword, format!("{value} is below {rule}")));
                        }
                        if keyword == "maximum" && number > bound {
                            return Err(refused(at, keyword, format!("{value} is above {rule}")));
                        }
                    }
                }
                "allOf" => {
                    for sub in branches(rule, "allOf", at)? {
                        self.check(doc, sub, value, at)?;
                    }
                }
                "anyOf" => {
                    let mut why = Vec::new();
                    let mut matched = false;
                    for sub in branches(rule, "anyOf", at)? {
                        match self.check(doc, sub, value, at) {
                            Ok(()) => {
                                matched = true;
                                break;
                            }
                            Err(Fault::Refused(reason)) => {
                                why.push((self.names_type(doc, sub, value), reason));
                            }
                            Err(fault @ Fault::Broken(_)) => return Err(fault),
                        }
                    }
                    if !matched {
                        // A branch that pins the value's own `type` is
                        // the one it meant to match: its refusal says why.
                        if let Some(index) = why.iter().position(|(named, _)| *named) {
                            return Err(Fault::Refused(why.swap_remove(index).1));
                        }
                        let all: Vec<String> =
                            why.iter().map(|(_, reason)| reason.to_string()).collect();
                        return Err(refused(
                            at,
                            "anyOf",
                            format!("matches no anyOf branch ({})", all.join("; ")),
                        ));
                    }
                }
                "oneOf" => {
                    let mut why = Vec::new();
                    let mut matched = 0;
                    for sub in branches(rule, "oneOf", at)? {
                        match self.check(doc, sub, value, at) {
                            Ok(()) => matched += 1,
                            Err(Fault::Refused(reason)) => {
                                why.push((self.names_type(doc, sub, value), reason));
                            }
                            Err(fault @ Fault::Broken(_)) => return Err(fault),
                        }
                    }
                    match matched {
                        1 => {}
                        0 => return Err(Fault::Refused(closest(at, why))),
                        n => {
                            return Err(refused(
                                at,
                                "oneOf",
                                format!("matches {n} oneOf branches, not one"),
                            ));
                        }
                    }
                }
                "not" => match self.check(doc, rule, value, at) {
                    Ok(()) => {
                        return Err(refused(at, "not", "matches what `not` refuses".to_owned()));
                    }
                    Err(Fault::Refused(_)) => {}
                    Err(fault @ Fault::Broken(_)) => return Err(fault),
                },
                "if" => {
                    let branch = match self.check(doc, rule, value, at) {
                        Ok(()) => keywords.get("then"),
                        Err(Fault::Refused(_)) => keywords.get("else"),
                        Err(fault @ Fault::Broken(_)) => return Err(fault),
                    };
                    if let Some(branch) = branch {
                        self.check(doc, branch, value, at)?;
                    }
                }
                other => {
                    return Err(broken(format!(
                        "{at}: the validator reads no `{other}` keyword"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Why no `oneOf` branch matched: the refusal of the branch whose
/// `type` constant the value names (the message it meant to be), else
/// of the first branch that failed on something other than its `type`,
/// else that no branch names its type.
fn closest(at: &str, why: Vec<(bool, Refusal)>) -> Refusal {
    let typed = format!("{at}.type");
    let pick = why.iter().position(|(named, _)| *named).or_else(|| {
        why.iter()
            .position(|(_, reason)| !(reason.at == typed && reason.keyword == "const"))
    });
    match pick {
        Some(index) => why.into_iter().nth(index).map(|(_, reason)| reason),
        None => None,
    }
    .unwrap_or_else(|| Refusal {
        at: at.to_owned(),
        keyword: "oneOf".to_owned(),
        detail: "its type is none this schema names".to_owned(),
    })
}

/// The subschemas of an `allOf`, `anyOf` or `oneOf`: a non-empty list.
fn branches<'a>(rule: &'a Value, keyword: &str, at: &str) -> Result<&'a [Value], Fault> {
    match rule.as_array() {
        Some(list) if !list.is_empty() => Ok(list),
        _ => Err(broken(format!("{at}: {keyword} is no non-empty list"))),
    }
}

fn is_type(name: &str, value: &Value) -> bool {
    match name {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => {
            value.is_i64() || value.is_u64() || value.as_f64().is_some_and(|n| n.fract() == 0.0)
        }
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        _ => false,
    }
}

/// JSON equality, numbers by value.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => match (x.as_i64(), y.as_i64()) {
            (Some(x), Some(y)) => x == y,
            _ => x.as_f64() == y.as_f64(),
        },
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(x, y)| same(x, y))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(key, x)| y.get(key).is_some_and(|y| same(x, y)))
        }
        _ => a == b,
    }
}
