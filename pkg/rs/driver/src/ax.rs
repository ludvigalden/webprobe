//! The accessibility-tree read behind `role=` and `label=` locators:
//! one no-filter `queryAXTree` inventory, `ignored` filtered
//! client-side, all matching in Rust. A match is a backend id, made
//! interactable per backend.

use regex::Regex;
use serde_json::{Value as Json, json};
use webprobe_plan::{Locator, Match};

use crate::Error;
use crate::page::{CdpPage, PageError};

/// The labellable role set of the grammar: `label=` answers these
/// roles only, so a name another role carries never matches.
const LABELLABLE: &[&str] = &[
    "textbox",
    "checkbox",
    "radio",
    "combobox",
    "listbox",
    "button",
    "switch",
    "searchbox",
    "spinbutton",
    "slider",
    "option",
    "progressbar",
    "meter",
];

/// A parsed `role=` or `label=` locator, as the matcher reads it.
#[derive(Clone, Debug)]
enum AxLocator {
    Role { role: String, name: Option<Match> },
    Label { label: Match },
}

/// One `role=`/`label=` target: its matcher and optional ordinal.
#[derive(Clone, Debug)]
struct AxTarget {
    locator: AxLocator,
    ordinal: Option<u64>,
}

/// The plain text one AX value field carries; a node without the field
/// answers the empty string, which an exact or substring matcher then
/// fails — never a crash on the protocol's shape.
fn value_text(value: &Option<crate::protocol::accessibility::AxValue>) -> String {
    value
        .as_ref()
        .and_then(|value| value.value.as_ref())
        .and_then(Json::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// Whitespace-normalised, lower-cased text: the `~=` normalisation.
fn folded(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Whether a computed name answers the matcher: exact is whole-string
/// and case-sensitive, `~=` a substring of the normalised text, `/re/`
/// an unanchored regular expression.
fn name_matches(want: &Match, name: &str) -> Result<bool, PageError> {
    let held = match want {
        Match::Exact(text) => name.trim() == *text,
        Match::Contains(text) => folded(name).contains(&folded(text)),
        Match::Pattern(pattern) => Regex::new(pattern)
            .map_err(|error| {
                PageError::Backend(Error::Protocol(format!(
                    "the locator pattern /{pattern}/: {error}"
                )))
            })?
            .is_match(name),
        _ => false,
    };
    Ok(held)
}

/// The backend ids a locator's matches name, in document order: the
/// ignored nodes never answer, and `label=` only the labellable roles.
fn backends(
    nodes: &[crate::protocol::accessibility::AxNode],
    target: &AxTarget,
) -> Result<Vec<i64>, PageError> {
    let mut matched = Vec::new();
    for node in nodes {
        if node.ignored {
            continue;
        }
        let Some(backend) = node.backend_dom_node_id else {
            continue;
        };
        let held = match &target.locator {
            AxLocator::Role { role, name } => {
                value_text(&node.role) == *role
                    && match name {
                        None => true,
                        Some(want) => name_matches(want, &value_text(&node.name))?,
                    }
            }
            AxLocator::Label { label } => {
                LABELLABLE.contains(&value_text(&node.role).as_str())
                    && name_matches(label, &value_text(&node.name))?
            }
        };
        if held {
            matched.push(backend);
        }
    }
    Ok(matched)
}

impl CdpPage {
    /// Whether the target is a `role=`/`label=` locator. A malformed
    /// or other kind answers false: the css floor raises those by name.
    pub(crate) fn is_ax(&self, target: &str) -> bool {
        matches!(
            webprobe_plan::parse_locator(target),
            Ok(Locator::Role { .. } | Locator::Label { .. })
        )
    }

    /// The parsed AX target, refusing the scopes the tree cannot hold.
    fn ax_target(&self, target: &str) -> Result<AxTarget, PageError> {
        let parsed = webprobe_plan::parse_locator(target).map_err(|_| {
            PageError::LocatorUnsupported(target.split('=').next().unwrap_or_default().to_owned())
        })?;
        let locator = match parsed {
            Locator::Role {
                role,
                name,
                ordinal,
            } => AxTarget {
                locator: AxLocator::Role { role, name },
                ordinal,
            },
            Locator::Label { label, ordinal } => AxTarget {
                locator: AxLocator::Label { label },
                ordinal,
            },
            other => return Err(PageError::LocatorUnsupported(kind_of(&other).to_owned())),
        };
        if !self.frames.is_empty() {
            return Err(PageError::LocatorAxScope(
                target.to_owned(),
                "inside an in-frame block".to_owned(),
            ));
        }
        Ok(locator)
    }

    /// The AX matches of one target: the inventory read, then the
    /// client-side match. No verdicts — every caller picks its own.
    pub(crate) fn ax_backends(
        &mut self,
        target: &str,
    ) -> Result<(Vec<i64>, Option<u64>), PageError> {
        let parsed = self.ax_target(target)?;
        let nodes = self.session()?.ax_inventory().map_err(PageError::Backend)?;
        let matched = backends(&nodes, &parsed)?;
        Ok((matched, parsed.ordinal))
    }

    /// The one match of a target under the decision-6 verdicts: zero
    /// and several name themselves, an ordinal names the true count.
    pub(crate) fn ax_single(&mut self, target: &str) -> Result<(i64, u64), PageError> {
        let (matched, ordinal) = self.ax_backends(target)?;
        let count = matched.len() as u64;
        match ordinal {
            None => match matched.as_slice() {
                [only] => Ok((*only, count)),
                [] => Err(PageError::LocatorZero(target.to_owned())),
                _ => Err(PageError::LocatorAmbiguous(
                    target.to_owned(),
                    matched.len(),
                )),
            },
            Some(at) => match matched.get(at as usize - 1) {
                Some(only) => Ok((*only, count)),
                None => Err(PageError::LocatorOrdinalRange(
                    target.to_owned(),
                    at,
                    matched.len(),
                )),
            },
        }
    }

    /// Every match of a target: several is normal, zero is the error
    /// the all-matching reads name.
    pub(crate) fn ax_every(&mut self, target: &str) -> Result<(Vec<i64>, u64), PageError> {
        let (matched, _) = self.ax_backends(target)?;
        if matched.is_empty() {
            return Err(PageError::LocatorZero(target.to_owned()));
        }
        let count = matched.len() as u64;
        Ok((matched, count))
    }

    /// Every match of a target with no verdict at all: the reads where
    /// zero is a value (`count`, `list`) and the polls that wait
    /// through it.
    pub(crate) fn ax_soft(&mut self, target: &str) -> Result<(Vec<i64>, u64), PageError> {
        let (matched, _) = self.ax_backends(target)?;
        let count = matched.len() as u64;
        Ok((matched, count))
    }

    /// The one match a soft poll reads, its ordinal honoured: none
    /// while the element is not there yet or the ordinal outruns the
    /// matches — an observation, not an error.
    pub(crate) fn ax_soft_pick(&mut self, target: &str) -> Result<Option<(i64, u64)>, PageError> {
        let (matched, ordinal) = self.ax_backends(target)?;
        let count = matched.len() as u64;
        let at = ordinal.unwrap_or(1) as usize;
        Ok(matched.get(at - 1).map(|only| (*only, count)))
    }

    /// The remote object of one matched backend node.
    pub(crate) fn ax_object(&mut self, backend: i64) -> Result<String, PageError> {
        let page = self.session()?;
        let resolved = page
            .call("DOM.resolveNode", json!({ "backendNodeId": backend }))
            .map_err(PageError::Backend)?;
        resolved
            .pointer("/object/objectId")
            .and_then(Json::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                PageError::Backend(Error::Protocol(
                    "the matched ax node resolved to no object".into(),
                ))
            })
    }

    /// The interactable DOM node id of one matched backend node:
    /// identity on lightpanda, whose backend id is its registry id;
    /// the resolved node on chromium.
    pub(crate) fn ax_node(&mut self, backend: i64) -> Result<i64, PageError> {
        if self.light() {
            return Ok(backend);
        }
        let object = self.ax_object(backend)?;
        let node = self
            .session()?
            .call("DOM.requestNode", json!({ "objectId": object }))
            .map_err(PageError::Backend)?;
        node.get("nodeId")
            .and_then(Json::as_i64)
            .filter(|id| *id != 0)
            .ok_or_else(|| {
                PageError::Backend(Error::Protocol(
                    "the matched ax node resolved to no DOM node".into(),
                ))
            })
    }

    /// Run `body` — a script fragment seeing `e` and `n` — over one
    /// matched AX element. A body that answers a JSON string parses as
    /// the read paths' marker objects; one that answers a raw value
    /// arrives as that value.
    pub(crate) fn ax_body(
        &mut self,
        backend: i64,
        count: u64,
        body: &str,
    ) -> Result<Json, PageError> {
        let object = self.ax_object(backend)?;
        let out = self
            .session()?
            .call(
                "Runtime.callFunctionOn",
                json!({
                    "functionDeclaration": format!("function(e,n){{{body}}}"),
                    "objectId": object,
                    "arguments": [ { "objectId": object }, { "value": count } ],
                    "returnByValue": true,
                }),
            )
            .map_err(PageError::Backend)?;
        if let Some(details) = out.get("exceptionDetails") {
            let text = details
                .get("exception")
                .and_then(|exception| exception.get("description"))
                .or_else(|| details.get("text"))
                .and_then(Json::as_str)
                .unwrap_or("an unnamed exception");
            return Err(PageError::Backend(Error::Protocol(format!(
                "the read over the matched element threw: {text}"
            ))));
        }
        match out.pointer("/result/value") {
            Some(Json::String(text)) => serde_json::from_str(text)
                .map_err(|error| PageError::Backend(Error::Protocol(format!("the read: {error}")))),
            Some(other) => Ok(other.clone()),
            None => Err(PageError::Backend(Error::Protocol(
                "the read over the matched element answered no value".into(),
            ))),
        }
    }

    /// Park one matched element on the page under a stable index: the
    /// one handle a later evaluation must reach again, as an
    /// `in-frame` document expression.
    pub(crate) fn ax_keep(&mut self, backend: i64, index: usize) -> Result<(), PageError> {
        let object = self.ax_object(backend)?;
        self.session()?
            .call(
                "Runtime.callFunctionOn",
                json!({
                    "functionDeclaration": format!(
                        "function(){{(window.__webprobeKeep=window.__webprobeKeep||[])[{index}]=this;}}"
                    ),
                    "objectId": object,
                    "arguments": [],
                    "returnByValue": true,
                }),
            )
            .map_err(PageError::Backend)?;
        Ok(())
    }

    /// Run one function in the page's main world with the matched
    /// elements as its spread arguments: the elision membership a
    /// layout-shift read needs, without leaving a handle behind.
    pub(crate) fn ax_call_over(
        &mut self,
        objects: &[String],
        body: &str,
    ) -> Result<Json, PageError> {
        let arguments: Vec<Json> = objects
            .iter()
            .map(|object| json!({ "objectId": object }))
            .collect();
        let out = self
            .session()?
            .call(
                "Runtime.callFunctionOn",
                json!({
                    "functionDeclaration": format!("function(...matched){{{body}}}"),
                    "objectId": &objects[0],
                    "arguments": arguments,
                    "returnByValue": true,
                }),
            )
            .map_err(PageError::Backend)?;
        if let Some(details) = out.get("exceptionDetails") {
            let text = details
                .get("exception")
                .and_then(|exception| exception.get("description"))
                .or_else(|| details.get("text"))
                .and_then(Json::as_str)
                .unwrap_or("an unnamed exception");
            return Err(PageError::Backend(Error::Protocol(format!(
                "the read over the matched elements threw: {text}"
            ))));
        }
        match out.pointer("/result/value") {
            Some(Json::String(text)) => serde_json::from_str(text)
                .map_err(|error| PageError::Backend(Error::Protocol(format!("the read: {error}")))),
            Some(other) => Ok(other.clone()),
            None => Err(PageError::Backend(Error::Protocol(
                "the read over the matched elements answered no value".into(),
            ))),
        }
    }
}

/// The floor spelling of a non-AX parsed locator, for its named
/// refusal.
fn kind_of(locator: &Locator) -> &'static str {
    match locator {
        Locator::Css { .. } => "css",
        Locator::TestId { .. } => "testid",
        Locator::Text { .. } => "text",
        Locator::Focused => "focused",
        Locator::FocusedWithin(_) => "focused within",
        Locator::Variable(_) => "variable",
        _ => "unknown",
    }
}
