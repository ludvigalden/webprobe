//! The accessibility-tree read behind `role=` and `label=` locators:
//! one no-filter `queryAXTree` inventory, `ignored` filtered
//! client-side, all matching in Rust. A match is a backend id, made
//! interactable per backend.

use regex::Regex;
use serde_json::{Value as Json, json};
use webprobe_plan::{Locator, Match};

use crate::Error;
use crate::page::{CdpPage, PageError, picked_of};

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
    // What the engines call the inputs ARIA has no role for.
    "Date",
    "DateTime",
    "InputTime",
    "ColorWell",
    "date",
    "month",
    "color",
    "file",
];

/// A choice's name without its options: the light engine names one inside
/// its own label with every option's text, which no reader hears there.
fn unlisted(
    nodes: &[crate::protocol::accessibility::AxNode],
    at: usize,
) -> Option<crate::protocol::accessibility::AxNode> {
    let node = &nodes[at];
    if !matches!(value_text(&node.role).as_str(), "combobox" | "listbox") {
        return None;
    }
    let one_line = |text: String| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let options = nodes[at + 1..]
        .iter()
        .take_while(|node| {
            matches!(
                value_text(&node.role).as_str(),
                "option" | "group" | "StaticText" | "InlineTextBox"
            )
        })
        .filter(|node| value_text(&node.role) == "option")
        .map(|node| one_line(value_text(&node.name)))
        // An empty choice, as "pick one" is often written, adds no words.
        .filter(|name| !name.is_empty())
        .map(|name| format!(" {name}"))
        .collect::<String>();
    let name = one_line(value_text(&node.name));
    if options.is_empty() || !name.contains(&options) {
        return None;
    }
    let mut node = node.clone();
    node.name.as_mut()?.value = Some(Json::String(name.replacen(&options, "", 1)));
    Some(node)
}

/// One node against the target, by its name or the one without options.
fn ax_match_at(
    nodes: &[crate::protocol::accessibility::AxNode],
    at: usize,
    target: &AxTarget,
) -> Result<Option<AxMatch>, PageError> {
    match ax_match(&nodes[at], target)? {
        Some(found) => Ok(Some(found)),
        None => match unlisted(nodes, at) {
            Some(node) => ax_match(&node, target),
            None => Ok(None),
        },
    }
}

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
/// an unanchored regular expression. One vocabulary across name, label
/// and text — the `text=` locator matches through this same function.
pub(crate) fn name_matches(want: &Match, name: &str) -> Result<bool, PageError> {
    let held = match want {
        // A no-break space reads as a space to anybody who writes one.
        Match::Exact(text) => {
            name.trim() == *text
                || name.replace('\u{a0}', " ").trim() == text.replace('\u{a0}', " ")
        }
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

/// What a browser names `node` by, from the DOM under it: its text and
/// its pictures' words.
fn dom_words(node: &Json, into: &mut String) {
    let tag = node
        .get("nodeName")
        .and_then(Json::as_str)
        .unwrap_or_default();
    match tag {
        "#text" => into.push_str(node["nodeValue"].as_str().unwrap_or_default()),
        "IMG" => {
            let attributes = node["attributes"].as_array();
            let alt = attributes.and_then(|all| {
                all.chunks(2)
                    .find(|pair| pair[0].as_str() == Some("alt"))
                    .and_then(|pair| pair.get(1)?.as_str())
            });
            into.push_str(alt.unwrap_or_default());
        }
        _ => {}
    }
    if !matches!(tag, "SCRIPT" | "STYLE") {
        for child in node["children"].as_array().into_iter().flatten() {
            dom_words(child, into);
        }
    }
}

/// The light engine names no cell by its text, and a table by all of its
/// text: give each the name a browser computes, a table's from its
/// caption.
fn name_from_content(nodes: &mut [crate::protocol::accessibility::AxNode], document: &Json) {
    let mut names = std::collections::HashMap::new();
    let mut left = vec![document];
    while let Some(node) = left.pop() {
        let children = node["children"].as_array();
        left.extend(children.into_iter().flatten());
        let Some(id) = node["backendNodeId"].as_i64() else {
            continue;
        };
        let named = match node["nodeName"].as_str() {
            Some("TD" | "TH") => Some(node),
            Some("TABLE") => {
                children.and_then(|all| all.iter().find(|child| child["nodeName"] == "CAPTION"))
            }
            _ => None,
        };
        if let Some(named) = named {
            let mut words = String::new();
            dom_words(named, &mut words);
            names.insert(id, words.split_whitespace().collect::<Vec<_>>().join(" "));
        }
    }
    for node in nodes {
        let role = value_text(&node.role);
        let wanted = match role.as_str() {
            "cell" | "gridcell" => value_text(&node.name).is_empty(),
            "table" => true,
            _ => false,
        };
        if wanted
            && let Some(words) = node.backend_dom_node_id.and_then(|id| names.get(&id))
            && let Some(mut name) = node.role.clone()
        {
            name.value = Some(Json::String(words.clone()));
            node.name = Some(name);
        }
    }
}

/// The backend ids a locator's matches name, in document order: the
/// ignored nodes never answer, and `label=` only the labellable roles.
fn backends(
    nodes: &[crate::protocol::accessibility::AxNode],
    target: &AxTarget,
) -> Result<Vec<i64>, PageError> {
    let found = found_over(nodes, target)?;
    Ok(found.into_iter().map(|found| found.backend).collect())
}

/// The matches in document order. A choice's option of the same words as
/// a field's label is no second field: it answers `label=` only where
/// nothing else does.
fn found_over(
    nodes: &[crate::protocol::accessibility::AxNode],
    target: &AxTarget,
) -> Result<Vec<AxMatch>, PageError> {
    let mut matched = Vec::new();
    for at in 0..nodes.len() {
        if let Some(found) = ax_match_at(nodes, at, target)? {
            matched.push(found);
        }
    }
    if matches!(target.locator, AxLocator::Label { .. })
        && matched.iter().any(|found| found.role != "option")
    {
        matched.retain(|found| found.role != "option");
    }
    Ok(matched)
}

/// One matched accessibility node, as a cross-class measurement tool
/// reads it: the backend id execution would act on, with the node's
/// own role and computed name.
#[derive(Clone, Debug)]
pub struct AxMatch {
    pub backend: i64,
    pub role: String,
    pub name: String,
}

/// The product's own `role=`/`label=` matching over a supplied
/// inventory: the same parse, ignored filtering, role equality, name
/// matcher and labellable set execution resolves those locators with.
/// Exposed so cross-class measurement tools apply this matcher instead
/// of re-implementing it; the page-level scope refusals (frames) do
/// not apply, because the caller owns the page it measured, and the
/// ordinal is deliberately ignored: the measurement reads the whole
/// match list, not the one element an ordinal would pick.
pub fn matches_over(
    target: &str,
    nodes: &[crate::protocol::accessibility::AxNode],
) -> Result<Vec<AxMatch>, PageError> {
    let parsed = parse_ax_target(target)?;
    found_over(nodes, &parsed)
}

/// The parsed `role=`/`label=` locator, refusing the other kinds.
fn parse_ax_target(target: &str) -> Result<AxTarget, PageError> {
    let parsed = webprobe_plan::parse_locator(target)
        .map_err(|_| PageError::LocatorUnparseable(target.to_owned()))?;
    match parsed {
        Locator::Role {
            role,
            name,
            ordinal,
        } => Ok(AxTarget {
            locator: AxLocator::Role { role, name },
            ordinal,
        }),
        Locator::Label { label, ordinal } => Ok(AxTarget {
            locator: AxLocator::Label { label },
            ordinal,
        }),
        other => Err(PageError::LocatorUnsupported(kind_of(&other).to_owned())),
    }
}

/// `img` and `image` are one role by two names, and each browser reports the
/// one it likes.
fn same_role(role: &str, want: &str) -> bool {
    let picture = |role: &str| matches!(role, "img" | "image");
    role == want || (picture(role) && picture(want))
}

/// Whether one node answers the target, and the match it yields.
fn ax_match(
    node: &crate::protocol::accessibility::AxNode,
    target: &AxTarget,
) -> Result<Option<AxMatch>, PageError> {
    if node.ignored {
        return Ok(None);
    }
    let Some(backend) = node.backend_dom_node_id else {
        return Ok(None);
    };
    let role = value_text(&node.role);
    let name = value_text(&node.name);
    let held = match &target.locator {
        AxLocator::Role {
            role: want,
            name: want_name,
        } => {
            same_role(&role, want)
                && match want_name {
                    None => true,
                    Some(want) => name_matches(want, &name)?,
                }
        }
        AxLocator::Label { label } => {
            LABELLABLE.contains(&role.as_str()) && name_matches(label, &name)?
        }
    };
    Ok(held.then_some(AxMatch {
        backend,
        role,
        name,
    }))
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
        let parsed = parse_ax_target(target)?;
        if !self.frames.is_empty() {
            return Err(PageError::LocatorAxScope(
                target.to_owned(),
                "inside an in-frame block".to_owned(),
            ));
        }
        Ok(parsed)
    }

    /// The AX matches of one target: the inventory read, then the
    /// client-side match. No verdicts — every caller picks its own.
    pub(crate) fn ax_backends(
        &mut self,
        target: &str,
    ) -> Result<(Vec<i64>, Option<u64>), PageError> {
        let parsed = self.ax_target(target)?;
        let mut nodes =
            self.reread(|page| page.session()?.ax_inventory().map_err(PageError::Backend))?;
        if self.light()
            && nodes.iter().any(|node| {
                matches!(
                    value_text(&node.role).as_str(),
                    "cell" | "gridcell" | "table"
                )
            })
        {
            let document = self
                .session()?
                .call("DOM.getDocument", json!({ "depth": -1 }))
                .map_err(PageError::Backend)?;
            name_from_content(&mut nodes, &document["root"]);
        }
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
        let (matched, count) = self.ax_soft(target)?;
        if matched.is_empty() {
            return Err(PageError::LocatorZero(target.to_owned()));
        }
        Ok((matched, count))
    }

    /// Every match of a target with no verdict at all: the reads where
    /// zero is a value (`count`, `list`) and the polls that wait
    /// through it.
    pub(crate) fn ax_soft(&mut self, target: &str) -> Result<(Vec<i64>, u64), PageError> {
        let (matched, ordinal) = self.ax_backends(target)?;
        let count = matched.len() as u64;
        Ok((picked_of(matched, ordinal), count))
    }

    /// The remote object of one matched backend node.
    pub(crate) fn ax_object(&mut self, backend: i64) -> Result<String, PageError> {
        let page = self.session()?;
        // The world's number may be another's by now, the page's own even:
        // the object says whose it is, and stays so.
        let resolve = || {
            let world = page.world(page.patience())?;
            let resolved = page.call(
                "DOM.resolveNode",
                json!({ "backendNodeId": backend, "executionContextId": world }),
            )?;
            if page.is_ours(&resolved["object"]["objectId"])? {
                Ok(resolved)
            } else {
                Err(Error::Protocol(
                    "Cannot find context with specified id".to_owned(),
                ))
            }
        };
        // The world kept may have gone with the last document.
        let resolved = resolve()
            .or_else(|_| {
                page.leave_world();
                resolve()
            })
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
    /// matched AX element: the shared object runner over its remote
    /// object.
    pub(crate) fn ax_body(
        &mut self,
        backend: i64,
        count: u64,
        body: &str,
    ) -> Result<Json, PageError> {
        let object = self.ax_object(backend)?;
        self.object_body(&object, count, body)
    }

    /// Run one function in webprobe's own world with the matched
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
            Some(Json::String(text)) => crate::transport::parse_json(text)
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
pub(crate) fn kind_of(locator: &Locator) -> &'static str {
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
