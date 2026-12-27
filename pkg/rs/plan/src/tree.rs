//! The document tree behind a typed reading. Containers reach the typed
//! stream only as scope markers, so the tree is parsed from the text;
//! both number nodes in pre-order, and each typed item is checked
//! against the node it claims.

use std::collections::HashMap;

use kdlith_parse::{Event, Locator, Parser, Value};
use webprobe_kdl::{Item, Reading, TypedItem};

use crate::refusal::Site;

/// A scalar as the document wrote it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Scalar {
    String(String),
    Number(String),
    Bool(bool),
    Null,
}

impl Scalar {
    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Scalar::String(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn number(&self) -> Option<u64> {
        match self {
            Scalar::Number(text) => text.replace('_', "").parse().ok(),
            _ => None,
        }
    }
}

/// A number as its digits: KDL also spells `1_000` and `0x3e8`, and a
/// comparison reads the text.
pub fn plain_number(spelled: &str) -> String {
    let bare = spelled.replace('_', "");
    let (sign, digits) = match bare.strip_prefix(['-', '+']) {
        Some(rest) => (if bare.starts_with('-') { "-" } else { "" }, rest),
        None => ("", bare.as_str()),
    };
    let radix = match digits.get(..2) {
        Some("0x") => 16,
        Some("0o") => 8,
        Some("0b") => 2,
        _ => return bare,
    };
    match u128::from_str_radix(&digits[2..], radix) {
        Ok(value) => format!("{sign}{value}"),
        Err(_) => spelled.to_owned(),
    }
}

/// One node of one document.
pub(crate) struct Node<'r> {
    pub(crate) name: String,
    pub(crate) args: Vec<Scalar>,
    pub(crate) props: Vec<(String, Scalar)>,
    pub(crate) children: Vec<usize>,
    pub(crate) site: Site,
    /// The typed value, for a record or declaration.
    pub(crate) item: Option<&'r Item>,
}

impl Node<'_> {
    pub(crate) fn prop(&self, name: &str) -> Option<&Scalar> {
        self.props
            .iter()
            .rev()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    }

    pub(crate) fn arg(&self, at: usize) -> Option<&Scalar> {
        self.args.get(at)
    }
}

/// One document: its path as the reading showed it and its nodes, in
/// pre-order, with the top-level nodes listed.
pub(crate) struct Document<'r> {
    pub(crate) source: u32,
    pub(crate) path: String,
    pub(crate) nodes: Vec<Node<'r>>,
    pub(crate) roots: Vec<usize>,
    /// The unquoted values a `//` cuts short.
    pub(crate) cut: Vec<Site>,
}

/// A node of the reading: its document's position and its index there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct At {
    pub(crate) doc: usize,
    pub(crate) node: usize,
}

/// Every document of a reading, the entry first.
pub(crate) struct Forest<'r> {
    pub(crate) docs: Vec<Document<'r>>,
    by_source: HashMap<u32, usize>,
}

impl<'r> Forest<'r> {
    pub(crate) fn node(&self, at: At) -> &Node<'r> {
        &self.docs[at.doc].nodes[at.node]
    }

    pub(crate) fn doc_of(&self, source: u32) -> Option<usize> {
        self.by_source.get(&source).copied()
    }

    /// Build the forest and join each typed item to its node; any item
    /// that does not land on a node of its own name is a broken contract.
    pub(crate) fn build(reading: &'r Reading<Item>) -> Result<Self, String> {
        let mut docs = Vec::new();
        let mut by_source = HashMap::new();
        for item in reading.items() {
            if let TypedItem::Document {
                source, path, text, ..
            } = item
                && !by_source.contains_key(&source.0)
            {
                by_source.insert(source.0, docs.len());
                docs.push(parse(source.0, path, text)?);
            }
        }
        for item in reading.items() {
            let (node, name, value) = match item {
                TypedItem::Record {
                    node,
                    node_name,
                    value,
                    ..
                }
                | TypedItem::Declaration {
                    node,
                    node_name,
                    value,
                    ..
                } => (node, node_name, value),
                _ => continue,
            };
            let doc = by_source
                .get(&node.source.0)
                .ok_or_else(|| format!("a typed {name} names an unread document"))?;
            let document = &mut docs[*doc];
            let path = &document.path;
            let slot = document
                .nodes
                .get_mut(node.index as usize)
                .filter(|slot| slot.name == *name)
                .ok_or_else(|| {
                    format!(
                        "a typed {name} does not match node {} of {path}",
                        node.index
                    )
                })?;
            slot.item = Some(value);
        }
        Ok(Self { docs, by_source })
    }
}

/// Parse one document into its node table.
fn parse<'r>(source: u32, path: &str, text: &str) -> Result<Document<'r>, String> {
    let mut parser = Parser::new(text);
    let locator = Locator::new(text);
    let mut nodes: Vec<Node<'r>> = Vec::new();
    let mut roots = Vec::new();
    let mut cut = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    loop {
        let event = parser
            .next_event()
            .map_err(|error| format!("{path} no longer parses: {error:?}"))?;
        let Some(event) = event else { break };
        match event.item {
            Event::Node { name, .. } => {
                let at = nodes.len();
                let span = locator.locate(event.span);
                nodes.push(Node {
                    name: name.into_owned(),
                    args: Vec::new(),
                    props: Vec::new(),
                    children: Vec::new(),
                    site: Site::new(path, span.start.line, span.start.column),
                    item: None,
                });
                match open.last() {
                    Some(parent) => nodes[*parent].children.push(at),
                    None => roots.push(at),
                }
                open.push(at);
            }
            Event::Entry(entry) => {
                let Some(current) = open.last() else {
                    return Err(format!("{path}: an entry outside any node"));
                };
                if let Value::String(left) = &entry.value
                    && is_cut(text, event.span.end as usize, left)
                {
                    let span = locator.locate(event.span);
                    let site = Site::new(path, span.start.line, span.start.column);
                    cut.push(site);
                }
                let value = match entry.value {
                    Value::String(text) => Scalar::String(text.into_owned()),
                    Value::Number(number) => Scalar::Number(plain_number(number.text())),
                    Value::Bool(flag) => Scalar::Bool(flag),
                    _ => Scalar::Null,
                };
                match entry.name {
                    Some(key) => nodes[*current].props.push((key.into_owned(), value)),
                    None => nodes[*current].args.push(value),
                }
            }
            Event::End => {
                open.pop();
            }
            _ => {}
        }
    }
    Ok(Document {
        source,
        path: path.to_owned(),
        nodes,
        roots,
        cut,
    })
}

/// What a `value-cut-by-comment` refusal says. It names no part of the
/// value, which may be a secret.
pub const VALUE_CUT: &str = "`//` begins a comment and cuts the value written before it: quote \
                             a URL";

/// The line and column of every unquoted value of `text` that a `//`
/// cuts short, for a document that is read but not lowered, as a
/// provider manifest is. A text that does not parse has none: its
/// reading already refused it.
#[must_use]
pub fn cut_values(path: &str, text: &str) -> Vec<(u32, u32)> {
    let cut = parse(0, path, text).map(|doc| doc.cut).unwrap_or_default();
    cut.into_iter()
        .map(|site| (site.line, site.column))
        .collect()
}

/// Whether the entry ending at byte `end` wrote the value `left` without
/// quotes and a `//` follows it at once: `goto http://host` reads as the
/// value `http:` and a comment. A quoted value ends in its quote.
fn is_cut(text: &str, end: usize, left: &str) -> bool {
    let (Some(read), Some(rest)) = (text.get(..end), text.get(end..)) else {
        return false;
    };
    left.ends_with(':') && read.ends_with(left) && rest.starts_with("//")
}
