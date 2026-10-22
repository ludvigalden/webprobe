//! `${…}` references inside document strings.

use crate::refusal::Code;

/// One `${…}` reference: its head name and the path after it, as written.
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
                format!("{text:?} writes `$${{`; there is no escape for a literal `${{`"),
            ));
        }
        let Some(length) = text[open + 2..].find('}') else {
            return Err((
                Code::InterpolationMalformed,
                format!("{text:?} opens `${{` without closing it"),
            ));
        };
        let body = &text[open + 2..open + 2 + length];
        let name = head(body).ok_or_else(|| {
            (
                Code::InterpolationMalformed,
                format!("`${{{body}}}` in {text:?} is not a name with an optional path"),
            )
        })?;
        let close = open + 2 + length + 1;
        found.push(Reference {
            name: name.to_owned(),
            whole: open == 0 && close == text.len(),
        });
        at = close;
    }
    Ok(found)
}

/// The head name of a reference body `name(.segment | [index])*`.
fn head(body: &str) -> Option<&str> {
    let end = body.find(['.', '[']).unwrap_or(body.len());
    let name = &body[..end];
    if !is_name(name) {
        return None;
    }
    let mut rest = &body[end..];
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('.') {
            let end = after.find(['.', '[']).unwrap_or(after.len());
            if !is_name(&after[..end]) {
                return None;
            }
            rest = &after[end..];
        } else if let Some(after) = rest.strip_prefix('[') {
            let end = after.find(']')?;
            if end == 0 || !after[..end].bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            rest = &after[end + 1..];
        } else {
            return None;
        }
    }
    Some(name)
}

/// The `VarName` spelling: lowercase words joined by single hyphens.
fn is_name(text: &str) -> bool {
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
