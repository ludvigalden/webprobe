//! The locator grammar: `kind=value [predicate] [~ordinal]`, `focused`,
//! `focused within <locator>`, or a whole-string `${…}` reference.

use regex::Regex;

use crate::refusal::Code;
use crate::template;

/// How a name, label or text value is matched.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Match {
    /// Whole-string, case-sensitive.
    Exact(String),
    /// Substring, case-insensitive, whitespace-normalised.
    Contains(String),
    /// Unanchored regular expression.
    Pattern(String),
}

/// A parsed locator.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Locator {
    Css {
        selector: String,
        ordinal: Option<u64>,
    },
    TestId {
        id: String,
        ordinal: Option<u64>,
    },
    Role {
        role: String,
        name: Option<Match>,
        ordinal: Option<u64>,
    },
    Label {
        label: Match,
        ordinal: Option<u64>,
    },
    Text {
        text: Match,
        ordinal: Option<u64>,
    },
    Focused,
    FocusedWithin(Box<Locator>),
    /// A whole-string `${name…}` reference, by its head name.
    Variable(String),
}

type Refused = (Code, String);

/// Parse one locator, or name the first way it breaks the grammar.
pub fn parse(text: &str) -> Result<Locator, Refused> {
    if text == "focused" {
        return Ok(Locator::Focused);
    }
    if let Some(inner) = text.strip_prefix("focused within ") {
        return parse(inner).map(|inner| Locator::FocusedWithin(Box::new(inner)));
    }
    if text.starts_with("${") {
        return match template::references(text)?.as_slice() {
            [reference] if reference.whole => Ok(Locator::Variable(reference.name.clone())),
            _ => Err(malformed(
                text,
                "a variable locator is one whole `${…}` reference",
            )),
        };
    }
    let (kind, value) = text
        .split_once('=')
        .ok_or_else(|| malformed(text, "it has no `kind=`"))?;
    let (value, ordinal) = ordinal(text, value)?;
    match kind {
        "css" => Ok(Locator::Css {
            selector: nonempty(text, value)?.to_owned(),
            ordinal,
        }),
        "testid" => Ok(Locator::TestId {
            id: nonempty(text, value)?.to_owned(),
            ordinal,
        }),
        "role" => role(text, value, ordinal),
        "label" | "label~" => Ok(Locator::Label {
            label: matcher(text, value, kind.ends_with('~'))?,
            ordinal,
        }),
        "text" | "text~" => Ok(Locator::Text {
            text: matcher(text, value, kind.ends_with('~'))?,
            ordinal,
        }),
        _ => Err(malformed(text, &format!("`{kind}` is not a locator kind"))),
    }
}

/// Split a trailing `~n` ordinal off the value: 1-based, canonical.
fn ordinal<'a>(text: &str, value: &'a str) -> Result<(&'a str, Option<u64>), Refused> {
    let Some(at) = value.rfind('~') else {
        return Ok((value, None));
    };
    let digits = &value[at + 1..];
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok((value, None));
    }
    match digits.parse::<u64>() {
        Ok(n) if n >= 1 && !digits.starts_with('0') => Ok((&value[..at], Some(n))),
        _ => Err((
            Code::LocatorOrdinal,
            format!("{text:?}: the ordinal `~{digits}` must be a canonical number from 1"),
        )),
    }
}

/// `role=<role>` with an optional `[name=…]` or `[name~=…]` predicate.
fn role(text: &str, value: &str, ordinal: Option<u64>) -> Result<Locator, Refused> {
    let (role, predicate) = match value.split_once('[') {
        Some((role, rest)) => {
            let body = rest
                .strip_suffix(']')
                .ok_or_else(|| malformed(text, "its `[` is not closed by a final `]`"))?;
            (role, Some(body))
        }
        None => (value, None),
    };
    if role.is_empty() || !role.bytes().all(|byte| byte.is_ascii_lowercase()) {
        return Err(malformed(text, "a role is lowercase letters"));
    }
    let name = match predicate {
        None => None,
        Some(body) => {
            let (key, rest) = body
                .split_once('=')
                .ok_or_else(|| malformed(text, "its predicate has no `=`"))?;
            let (key, contains) = match key.strip_suffix('~') {
                Some(key) => (key, true),
                None => (key, false),
            };
            if key != "name" {
                return Err((
                    Code::LocatorPredicate,
                    format!("{text:?}: a role admits only a `name` predicate, not `{key}`"),
                ));
            }
            Some(matcher(text, rest, contains)?)
        }
    };
    Ok(Locator::Role {
        role: role.to_owned(),
        name,
        ordinal,
    })
}

/// A quoted string, a `/regex/`, or bare text; `~` selects substring.
fn matcher(text: &str, value: &str, contains: bool) -> Result<Match, Refused> {
    let value = nonempty(text, value)?;
    if let Some(quoted) = value.strip_prefix('"') {
        let inner = quoted
            .strip_suffix('"')
            .filter(|inner| !inner.is_empty())
            .ok_or_else(|| malformed(text, "a quoted value is closed by `\"` and not empty"))?;
        let inner = inner.replace("\\\"", "\"");
        return Ok(if contains {
            Match::Contains(inner)
        } else {
            Match::Exact(inner)
        });
    }
    if let Some(pattern) = value.strip_prefix('/') {
        let pattern = pattern
            .strip_suffix('/')
            .filter(|pattern| !pattern.is_empty())
            .ok_or_else(|| malformed(text, "a regular expression is closed by `/`"))?;
        if contains {
            return Err(malformed(
                text,
                "`~=` takes a string, not a regular expression",
            ));
        }
        Regex::new(pattern).map_err(|error| {
            let why = error.to_string();
            let why = why.lines().last().unwrap_or("").trim().to_owned();
            (
                Code::LocatorRegex,
                format!("{text:?}: /{pattern}/ does not compile: {why}"),
            )
        })?;
        return Ok(Match::Pattern(pattern.to_owned()));
    }
    Ok(if contains {
        Match::Contains(value.to_owned())
    } else {
        Match::Exact(value.to_owned())
    })
}

fn nonempty<'a>(text: &str, value: &'a str) -> Result<&'a str, Refused> {
    if value.is_empty() {
        Err(malformed(text, "its value is empty"))
    } else {
        Ok(value)
    }
}

fn malformed(text: &str, why: &str) -> Refused {
    (Code::LocatorMalformed, format!("{text:?}: {why}"))
}
