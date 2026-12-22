//! What a host file's bytes become when a read binds them: the file
//! formats, json-path selection and pattern groups. Each failure is the
//! message a `host-read-unmatched` refusal carries.

use webprobe_kdl::types::FileFormat;

use crate::host::HostValue;

/// One read file's value by its format.
pub(crate) fn file_value(bytes: &[u8], format: FileFormat) -> Result<HostValue, String> {
    match format {
        FileFormat::Text => Ok(HostValue::Text(String::from_utf8_lossy(bytes).into_owned())),
        FileFormat::Lines => Ok(HostValue::Lines(
            String::from_utf8_lossy(bytes)
                .lines()
                .filter(|line| !line.trim().is_empty())
                .map(str::to_owned)
                .collect(),
        )),
        FileFormat::Json => {
            let text = String::from_utf8_lossy(bytes).into_owned();
            let document: serde_json::Value = serde_json::from_str(&text)
                .map_err(|error| format!("the file is not one json document: {error}"))?;
            Ok(HostValue::Json(document))
        }
    }
}

/// One regex capture group of a host file's text.
pub(crate) fn regex_group(text: &str, pattern: &str, group: Option<u64>) -> Result<String, String> {
    let regex = regex::Regex::new(pattern)
        .map_err(|error| format!("the pattern does not compile: {error}"))?;
    let group = group.unwrap_or(1) as usize;
    regex
        .captures(text)
        .and_then(|captures| captures.get(group).map(|found| found.as_str().to_owned()))
        .ok_or_else(|| format!("`{pattern}` matched nothing to take group {group} from"))
}

/// One step of a json-path.
#[derive(Debug, PartialEq)]
enum Step {
    /// `.name` or `["name"]`: one entry of an object.
    Field(String),
    /// `[n]`: one element of an array.
    Index(usize),
    /// `[?(@.name)]`, `[?(@.name == literal)]` or `[?(@.name != literal)]`:
    /// the array's elements the test holds for.
    Filter { field: String, test: Option<Test> },
}

/// The comparison of a filter: `==` or `!=` against one json literal.
#[derive(Debug, PartialEq)]
struct Test {
    equal: bool,
    literal: serde_json::Value,
}

/// The steps of a json-path, or why it is not one. The grammar:
///
/// ```text
/// path    = "$" step*
/// step    = "." name | "[" quoted "]" | "[" digits "]" | filter
/// name    = a run of characters up to the next "." or "["
/// quoted  = '"' key '"'            (key: any characters but '"')
/// filter  = "[?(" "@" member [ space* op space* literal ] ")]"
/// member  = "." name | "[" quoted "]"
/// op      = "==" | "!="
/// literal = a json string, number, true, false or null
/// ```
fn parse(path: &str) -> Result<Vec<Step>, String> {
    let mut rest = path.strip_prefix('$').ok_or("a json-path starts at `$`")?;
    let mut steps = Vec::new();
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('.') {
            let end = after.find(['.', '[']).unwrap_or(after.len());
            if end == 0 {
                return Err(format!("`{path}` names an empty field after a `.`"));
            }
            steps.push(Step::Field(after[..end].to_owned()));
            rest = &after[end..];
        } else if let Some(after) = rest.strip_prefix("[?(") {
            let (step, next) = filter(after).map_err(|why| format!("`{path}`: {why}"))?;
            steps.push(step);
            rest = next;
        } else if let Some(after) = rest.strip_prefix('[') {
            if after.starts_with('"') {
                let (key, next) = quoted(after)
                    .ok_or_else(|| format!("`{path}` opens a quoted key it never closes"))?;
                steps.push(Step::Field(key.to_owned()));
                rest = next;
                continue;
            }
            let end = after
                .find(']')
                .ok_or_else(|| format!("`{path}` opens an index it never closes"))?;
            let selector = &after[..end];
            steps.push(match selector.parse::<usize>() {
                Ok(at) => Step::Index(at),
                Err(_) if selector.is_empty() => {
                    return Err(format!("`{path}` has an empty `[]`"));
                }
                Err(_) => Step::Field(selector.to_owned()),
            });
            rest = &after[end + 1..];
        } else {
            return Err(format!("`{rest}` is not a json-path step"));
        }
    }
    Ok(steps)
}

/// A quoted key `"key"]` — the text after the `[` — and what follows
/// the `]`.
fn quoted(after: &str) -> Option<(&str, &str)> {
    let inner = after.strip_prefix('"')?;
    let end = inner.find('"')?;
    let next = inner[end + 1..].strip_prefix(']')?;
    (end > 0).then_some((&inner[..end], next))
}

/// One filter, from the text after `[?(`, and what follows its `)]`.
fn filter(after: &str) -> Result<(Step, &str), String> {
    let rest = after
        .strip_prefix('@')
        .ok_or("a filter tests `@`, the element, as in `[?(@.type == \"x\")]`")?;
    let (field, rest) = if let Some(after) = rest.strip_prefix('.') {
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '=' | '!' | ')' | '.' | '['))
            .unwrap_or(after.len());
        if end == 0 {
            return Err("a filter names an empty field after `@.`".to_owned());
        }
        (after[..end].to_owned(), &after[end..])
    } else if let Some(after) = rest.strip_prefix('[') {
        let (key, next) = quoted(after).ok_or("a filter opens a quoted key it never closes")?;
        (key.to_owned(), next)
    } else {
        return Err(
            "a filter tests one field of the element, `@.name` or `@[\"name\"]`".to_owned(),
        );
    };
    let rest = rest.trim_start();
    if let Some(next) = rest.strip_prefix(")]") {
        return Ok((Step::Filter { field, test: None }, next));
    }
    let (equal, rest) = if let Some(next) = rest.strip_prefix("==") {
        (true, next)
    } else if let Some(next) = rest.strip_prefix("!=") {
        (false, next)
    } else {
        return Err(
            "a filter tests existence, `==` or `!=` against one literal; no other operator, \
             and no `&&`, `||` or nested path"
                .to_owned(),
        );
    };
    let rest = rest.trim_start();
    // A string is read as json reads it, up to its closing quote; any
    // other literal runs to the next space or `)`.
    let (literal, rest) = if rest.starts_with('"') {
        let mut stream = serde_json::Deserializer::from_str(rest).into_iter::<serde_json::Value>();
        let value = stream.next().and_then(Result::ok);
        let used = stream.byte_offset();
        (value, &rest[used..])
    } else {
        let end = rest
            .find(|c: char| c.is_whitespace() || c == ')')
            .unwrap_or(rest.len());
        (serde_json::from_str(&rest[..end]).ok(), &rest[end..])
    };
    let literal = match literal {
        Some(
            value @ (serde_json::Value::String(_)
            | serde_json::Value::Number(_)
            | serde_json::Value::Bool(_)
            | serde_json::Value::Null),
        ) => value,
        _ => {
            return Err(
                "a filter's literal is a json string in double quotes, a number, true, false \
                 or null"
                    .to_owned(),
            );
        }
    };
    let rest = rest.trim_start();
    let next = rest
        .strip_prefix(")]")
        .ok_or("a filter ends at its literal's `)]`")?;
    Ok((
        Step::Filter {
            field,
            test: Some(Test { equal, literal }),
        },
        next,
    ))
}

/// Whether two json values are equal, numbers by value: two whole ones
/// exactly, since past 2^53 a float would hold two ids as one.
fn same(left: &serde_json::Value, right: &serde_json::Value) -> bool {
    match (left, right) {
        (serde_json::Value::Number(a), serde_json::Value::Number(b)) => {
            a == b
                || ((a.is_f64() || b.is_f64()) && a.as_f64().is_some_and(|a| Some(a) == b.as_f64()))
        }
        _ => left == right,
    }
}

impl Step {
    /// Whether this filter holds for one array element. An element
    /// without the field (or not an object) holds no value to compare:
    /// it fails `==` and existence and passes `!=`.
    fn keeps(&self, element: &serde_json::Value) -> bool {
        let Step::Filter { field, test } = self else {
            return false;
        };
        let found = element.as_object().and_then(|fields| fields.get(field));
        match (found, test) {
            (found, None) => found.is_some(),
            (None, Some(test)) => !test.equal,
            (Some(found), Some(test)) => same(found, &test.literal) == test.equal,
        }
    }
}

/// The value a json-path selects in one parsed document.
fn select_steps(
    document: serde_json::Value,
    path: &str,
    steps: &[Step],
) -> Result<serde_json::Value, String> {
    let mut value = document;
    for step in steps {
        value = match step {
            Step::Field(field) => value
                .get(field.as_str())
                .cloned()
                .ok_or_else(|| format!("`{path}` selects no `{field}`"))?,
            Step::Index(at) => value
                .get(*at)
                .cloned()
                .ok_or_else(|| format!("`{path}` selects index {at} past the array"))?,
            Step::Filter { .. } => match &value {
                serde_json::Value::Array(items) => serde_json::Value::Array(
                    items
                        .iter()
                        .filter(|item| step.keeps(item))
                        .cloned()
                        .collect(),
                ),
                _ => return Err(format!("`{path}` filters a value that is not an array")),
            },
        };
    }
    Ok(value)
}

/// The value a json-path selects: `$`, `.field` and `["field"]` steps,
/// `[index]` steps and `[?(@.field == literal)]` filters over one
/// parsed document.
pub(crate) fn json_select(text: &str, path: &str) -> Result<serde_json::Value, String> {
    let document: serde_json::Value = serde_json::from_str(text)
        .map_err(|error| format!("the file is not one json document: {error}"))?;
    let steps = parse(path)?;
    select_steps(document, path, &steps)
}

/// The value a reference's path selects in a parsed document: `.field`
/// steps over objects and `[index]` steps over arrays, as the run
/// resolves the same path.
pub(crate) fn select<'a>(
    document: &'a serde_json::Value,
    path: &str,
) -> Result<&'a serde_json::Value, String> {
    let mut value = document;
    let mut rest = path;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('.') {
            let end = after.find(['.', '[']).unwrap_or(after.len());
            let field = &after[..end];
            value = value
                .get(field)
                .ok_or_else(|| format!("the file holds no `{field}`"))?;
            rest = &after[end..];
        } else if let Some((key, next)) =
            rest.strip_prefix('[').and_then(webprobe_plan::quoted_field)
        {
            value = value
                .get(key)
                .ok_or_else(|| format!("the file holds no `{key}`"))?;
            rest = next;
        } else if let Some(after) = rest.strip_prefix('[') {
            let end = after
                .find(']')
                .ok_or_else(|| format!("`{path}` opens an index it never closes"))?;
            let at: usize = after[..end]
                .parse()
                .map_err(|_| format!("`{path}` indexes with a non-number"))?;
            value = value
                .get(at)
                .ok_or_else(|| format!("the list holds fewer than {} values", at + 1))?;
            rest = &after[end + 1..];
        } else {
            return Err(format!("`{rest}` is not a path step"));
        }
    }
    Ok(value)
}
