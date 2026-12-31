//! `${…}` references inside document strings.

use crate::refusal::Code;

/// One `${…}` reference: its head name and whether it is the whole
/// string, as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reference {
    pub(crate) name: String,
    pub(crate) whole: bool,
}

/// The references a string holds, or the first malformation in it.
pub(crate) fn references(text: &str) -> Result<Vec<Reference>, (Code, String)> {
    let mut found = Vec::new();
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(offset) = text[at..].find("${") {
        let open = at + offset;
        if open > 0 && bytes[open - 1] == b'$' {
            return Err((
                Code::InterpolationEscape,
                format!(
                    "{text:?} writes `$${{`; there is no escape for a literal `${{`. For a dollar \
                     sign before a value, bind it first: `let dollar \"$\"`, then \
                     \"${{dollar}}${{…}}\""
                ),
            ));
        }
        let Some(close) = matching(text, open + 1) else {
            return Err((
                Code::InterpolationMalformed,
                format!("{text:?} opens `${{` without closing it"),
            ));
        };
        let body = &text[open + 2..close];
        let (body, filter) = split_filter(body);
        if let Some(filter) = filter
            && !FILTERS.contains(&filter)
        {
            return Err((
                Code::InterpolationMalformed,
                format!(
                    "`|{filter}` in {text:?} is no filter; the filters are {}",
                    FILTERS.join(", ")
                ),
            ));
        }
        // A filtered reference renders text, never the bound value itself.
        let whole = filter.is_none() && open == 0 && close + 1 == text.len();
        head(body, whole, &mut found).ok_or_else(|| {
            (
                Code::InterpolationMalformed,
                match unquoted(body) {
                    Some(quoted) => format!(
                        "`${{{body}}}` in {text:?} names a field with characters the plain form \
                         does not take; quote it: `${{{quoted}}}`, in a KDL string \
                         `#\"${{{quoted}}}\"#`"
                    ),
                    None => {
                        format!("`${{{body}}}` in {text:?} is not a name with an optional path")
                    }
                },
            )
        })?;
        at = close + 1;
    }
    Ok(found)
}

/// The filters a reference may end in: `url` percent-encodes the
/// rendered value as one URL component; `path` does the same for one
/// path segment and refuses a value that is empty, `.` or `..`, which
/// would move the address even encoded.
pub const FILTERS: [&str; 2] = ["url", "path"];

/// A reference body and the filter after its last top-level `|`, if
/// any. A `|` inside a nested `${…}` field segment is that segment's own.
pub fn split_filter(body: &str) -> (&str, Option<&str>) {
    let mut depth = 0usize;
    let mut split = None;
    for (at, byte) in body.bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b'|' if depth == 0 => split = Some(at),
            _ => {}
        }
    }
    match split {
        Some(at) => (&body[..at], Some(&body[at + 1..])),
        None => (body, None),
    }
}

/// The index of the `}` closing the `{` at `open`, braces nested by
/// `${…}` field references included.
fn matching(text: &str, open: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut at = open;
    while at < bytes.len() {
        match bytes[at] {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
        at += 1;
    }
    None
}

/// Validate one reference body `name(.segment | [index])*`, recording
/// its head and every name a nested field segment names.
fn head(body: &str, whole: bool, found: &mut Vec<Reference>) -> Option<()> {
    let end = body.find(['.', '[']).unwrap_or(body.len());
    let name = &body[..end];
    if !is_name(name) {
        return None;
    }
    found.push(Reference {
        name: name.to_owned(),
        whole,
    });
    let mut rest = &body[end..];
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('.') {
            let (segment, next) = split_field(after)?;
            if let Some(inner) = segment.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
                head(inner, false, found)?;
            } else if !is_field(segment) {
                return None;
            }
            rest = next;
        } else {
            let after = rest.strip_prefix('[')?;
            if after.starts_with('"') {
                let (_, next) = quoted_field(after)?;
                rest = next;
                continue;
            }
            let end = after.find(']')?;
            if end == 0 || !after[..end].bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            rest = &after[end + 1..];
        }
    }
    Some(())
}

/// The reference with the fields the plain form does not take written
/// quoted (`order.json.order_id` as `order.json["order_id"]`), where
/// that makes it one.
fn unquoted(body: &str) -> Option<String> {
    let end = body.find('.')?;
    let mut quoted = body[..end].to_owned();
    for field in body[end + 1..].split('.') {
        let (name, index) = field.split_at(field.find('[').unwrap_or(field.len()));
        if is_field(name) {
            quoted.push('.');
            quoted.push_str(name);
        } else {
            quoted.push_str(&format!("[\"{name}\"]"));
        }
        quoted.push_str(index);
    }
    head(&quoted, false, &mut Vec::new()).map(|()| quoted)
}

/// A quoted field segment `"key"]` — the text after the `[` — as its key
/// and the text after the `]`. A key is any nonempty run of characters
/// but `"`, `\`, `{`, `}`, `|` and control characters: the quotes keep
/// `.`, `[`, `]`, `-`, `_`, spaces and capitals out of the path
/// grammar, and the five it refuses are the ones the reference's own
/// scanning (braces, the filter bar) and the closing quote read.
pub fn quoted_field(after: &str) -> Option<(&str, &str)> {
    let inner = after.strip_prefix('"')?;
    let end = inner.find('"')?;
    let key = &inner[..end];
    let valid = !key.is_empty()
        && !key
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | '{' | '}' | '|'));
    let next = inner[end + 1..].strip_prefix(']')?;
    valid.then_some((key, next))
}

/// One path segment and the text after it: a plain run to the next
/// separator, or a whole braced reference that may hold separators of
/// its own.
fn split_field(text: &str) -> Option<(&str, &str)> {
    if !text.starts_with("${") {
        let end = text.find(['.', '[']).unwrap_or(text.len());
        return Some((&text[..end], &text[end..]));
    }
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    for (at, byte) in bytes.iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some((&text[..=at], &text[at + 1..]));
                }
            }
            _ => {}
        }
    }
    None
}

/// A path segment: a name, or a custom property's `--*` spelling — a
/// `style` read's fields are the property names it was asked for.
fn is_field(text: &str) -> bool {
    is_name(text) || text.strip_prefix("--").is_some_and(is_name)
}

/// The `VarName` spelling: lowercase words joined by single hyphens.
pub fn is_name(text: &str) -> bool {
    let mut words = text.split('-');
    let first = words.next().unwrap_or("");
    first.starts_with(|c: char| c.is_ascii_lowercase())
        && std::iter::once(first).chain(words).all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

/// One `${name.path}` reference as a run renders it: its head name, the
/// path after it, the filter it ends in, and the byte span of the whole
/// `${…}` for splicing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interpolation<'a> {
    pub name: &'a str,
    pub path: &'a str,
    /// The `|<filter>` the reference ends in, if any.
    pub filter: Option<&'a str>,
    /// Where the rendered text starts and ends, when splicing.
    pub open: usize,
    pub close: usize,
}

/// The first well-formed reference in `text` at or after byte `at`, as
/// the interpreter and vet's host reads render it.
pub fn next_interpolation(text: &str, at: usize) -> Option<Interpolation<'_>> {
    let open = at + text[at..].find("${")? + 2;
    let mut depth = 0u8;
    let mut close = open;
    for (offset, character) in text[open..].char_indices() {
        match character {
            '{' => depth = depth.saturating_add(1),
            '}' if depth == 0 => {
                close = open + offset;
                break;
            }
            '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    if close == open {
        return None;
    }
    let (body, filter) = split_filter(&text[open..close]);
    let end = body.find(['.', '[']).unwrap_or(body.len());
    let name = &body[..end];
    let valid = |word: &str| {
        !word.is_empty()
            && word
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    };
    valid(name).then(|| Interpolation {
        name,
        path: &body[end..],
        filter,
        open: open - 2,
        close: close + 1,
    })
}
