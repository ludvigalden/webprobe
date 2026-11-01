//! The executable program: the document lowered to a tree of contexts,
//! pages and steps, each step carrying its site. Node kinds without an
//! executor lower to [`Step::Unimplemented`], refused by name later.

use std::path::PathBuf;

use webprobe_kdl::Item;
use webprobe_kdl::Value;
use webprobe_kdl::types::{FieldKind, LoadState, Op, Order, Show};

use crate::lower::Lowering;
use crate::refusal::Site;
use crate::tree::{At, Scalar};

/// One executable step of the program, with the header facts beside it
/// on [`super::Plan`]. The fields are read by the interpreter and never
/// mutated; the tree is data, not behaviour. The enum is exhaustive on
/// purpose: a new node kind must reach every match, so it can never be
/// silently skipped.
#[derive(Clone, Debug)]
pub enum Step {
    Context {
        site: Site,
        name: Option<String>,
        children: Vec<Step>,
    },
    Page {
        site: Site,
        name: Option<String>,
        children: Vec<Step>,
    },
    Goto {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        url: String,
        wait_until: LoadState,
    },
    History {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        wait_until: LoadState,
        which: History,
    },
    WaitLoad {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        state: LoadState,
    },
    PageRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        title: bool,
    },
    ElementRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        target: String,
        kind: ElementKind,
    },
    AttrRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        target: String,
        name: String,
    },
    ListRead {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        target: String,
        fields: Vec<Field>,
        limit: Option<u64>,
    },
    Count {
        site: Site,
        label: Option<String>,
        optional: bool,
        timeout_ms: Option<u64>,
        capture: Option<String>,
        secret: bool,
        show: Show,
        target: String,
    },
    Expect {
        site: Site,
        label: Option<String>,
        actual: Value,
        op: Op,
        expected: Value,
        tol: Option<String>,
    },
    ExpectFields {
        site: Site,
        label: Option<String>,
        actual: Value,
        rows: Vec<Row>,
    },
    ExpectOrdered {
        site: Site,
        label: Option<String>,
        list: Value,
        asc: bool,
        strict: bool,
        key: Option<String>,
    },
    ExpectSameSet {
        site: Site,
        label: Option<String>,
        actual: Value,
        expected: Value,
    },
    /// A node whose kind has no executor yet, named for the refusal.
    Unimplemented {
        site: Site,
        name: String,
        detail: Option<String>,
    },
}

/// Which history direction a navigation step takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum History {
    Reload,
    Back,
    Forward,
}

/// Which element property an element read returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElementKind {
    Text,
    Html,
    Value,
}

/// One `field` of a `list` read.
#[derive(Clone, Debug)]
pub struct Field {
    pub name: String,
    pub kind: FieldKind,
    pub of: Option<String>,
    pub attr_name: Option<String>,
}

/// One `is` row of an `expect-fields`.
#[derive(Clone, Debug)]
pub struct Row {
    pub name: String,
    pub op: Op,
    pub expected: Value,
    pub tol: Option<String>,
}

/// The executable body of an accepted document, with the header facts
/// execution needs that the verdict does not: its `base`, and the
/// `serve` roots whose origins bind before the first step.
#[derive(Clone, Debug, Default)]
pub struct Program {
    pub base: Option<String>,
    pub serves: Vec<Serve>,
    pub body: Vec<Step>,
}

/// One `serve` header record as the run executes it.
#[derive(Clone, Debug)]
pub struct Serve {
    pub site: Site,
    /// The header's `as` name, bound to the served origin.
    pub name: String,
    /// The served root, canonical and under the document root.
    pub dir: PathBuf,
    /// The `Content-Security-Policy` every response carries, or none.
    pub csp: Option<String>,
}

/// Header children that configure the run, not execute in it.
const HEADER: &[&str] = &[
    "class", "wait-cap", "base", "root", "guard", "timeout", "param", "serve", "reserve", "forbid",
    "import",
];

/// The executable program of a lowered document: the entry probe's (or
/// fragment document's) body with every `include` expanded at its site,
/// and the header's `serve` roots, resolved by the caller, beside the
/// `base`.
pub(crate) fn build(
    lowering: &Lowering<'_, '_>,
    base: Option<String>,
    serves: Vec<Serve>,
) -> Program {
    let starts: Vec<At> = match lowering.probe() {
        Some(probe) => vec![probe],
        None => lowering.forest.docs[0]
            .roots
            .iter()
            .map(|node| At {
                doc: 0,
                node: *node,
            })
            .collect(),
    };
    let mut body = Vec::new();
    for start in starts {
        if lowering.forest.node(start).name == "fragment" {
            continue;
        }
        for child in lowering.forest.node(start).children.clone() {
            child_of(
                lowering,
                At {
                    doc: start.doc,
                    node: child,
                },
                &mut body,
            );
        }
    }
    Program { base, serves, body }
}

/// Append the step for one node, includes expanded at their site.
fn child_of(lowering: &Lowering<'_, '_>, at: At, into: &mut Vec<Step>) {
    let node = lowering.forest.node(at);
    let name = node.name.clone();
    if name == "fragment" || HEADER.contains(&name.as_str()) {
        return;
    }
    if name == "include"
        && let Some(Item::Include(include)) = node.item
    {
        if let Ok(fragment) = lowering.fragment_of(&include.fragment) {
            for child in lowering.forest.node(fragment).children.clone() {
                child_of(
                    lowering,
                    At {
                        doc: fragment.doc,
                        node: child,
                    },
                    into,
                );
            }
        }
        return;
    }
    into.push(step(lowering, at, &name, node.item));
}

/// The step for one node: a typed variant for a kind with an executor,
/// or [`Step::Unimplemented`] naming the node.
fn step(lowering: &Lowering<'_, '_>, at: At, name: &str, item: Option<&Item>) -> Step {
    use webprobe_kdl::Item;
    let site = lowering.forest.node(at).site.clone();
    let unimplemented = |detail: Option<String>| Step::Unimplemented {
        site: site.clone(),
        name: name.to_owned(),
        detail,
    };
    let name_arg = |lowering: &Lowering<'_, '_>| -> Option<String> {
        match lowering.forest.node(at).arg(0) {
            Some(Scalar::String(text)) => Some(text.clone()),
            _ => None,
        }
    };
    match (name, item) {
        ("context", _) => Step::Context {
            site,
            name: name_arg(lowering),
            children: children(lowering, at),
        },
        ("page", _) => Step::Page {
            site,
            name: name_arg(lowering),
            children: children(lowering, at),
        },
        ("goto", Some(Item::Goto(goto))) => Step::Goto {
            site,
            label: label(goto.label.as_ref()),
            optional: goto.optional,
            timeout_ms: goto.timeout_ms,
            capture: capture(goto.r#as.as_ref()),
            secret: goto.secret,
            show: goto.show,
            url: goto.url.as_str().to_owned(),
            wait_until: goto.wait_until,
        },
        (
            "reload" | "back" | "forward",
            Some(Item::Reload(history) | Item::Back(history) | Item::Forward(history)),
        ) => Step::History {
            site,
            label: label(history.label.as_ref()),
            optional: history.optional,
            timeout_ms: history.timeout_ms,
            wait_until: history.wait_until,
            which: match name {
                "reload" => History::Reload,
                "back" => History::Back,
                _ => History::Forward,
            },
        },
        ("wait-load", Some(Item::WaitLoad(wait))) => Step::WaitLoad {
            site,
            label: label(wait.label.as_ref()),
            optional: wait.optional,
            timeout_ms: wait.timeout_ms,
            state: wait.state,
        },
        ("url" | "title", Some(Item::Url(read) | Item::Title(read))) => Step::PageRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            secret: read.secret,
            show: read.show,
            title: name == "title",
        },
        (
            "text" | "html" | "value",
            Some(Item::Text(read) | Item::Html(read) | Item::Value(read)),
        ) => Step::ElementRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            secret: read.secret,
            show: read.show,
            target: read.target.as_str().to_owned(),
            kind: match name {
                "html" => ElementKind::Html,
                "value" => ElementKind::Value,
                _ => ElementKind::Text,
            },
        },
        ("attr", Some(Item::AttrRead(read))) => Step::AttrRead {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            secret: read.secret,
            show: read.show,
            target: read.target.as_str().to_owned(),
            name: read.name.clone(),
        },
        ("list", Some(Item::ListRead(read))) => {
            let style = read.fields.as_ref().is_some_and(|fields| {
                fields
                    .iter()
                    .any(|field| matches!(field.kind, FieldKind::Style))
            });
            if style {
                return unimplemented(Some("a `style` list field".to_owned()));
            }
            Step::ListRead {
                site,
                label: label(read.label.as_ref()),
                optional: read.optional,
                timeout_ms: read.timeout_ms,
                capture: capture(read.r#as.as_ref()),
                secret: read.secret,
                show: read.show,
                target: read.target.as_str().to_owned(),
                fields: read
                    .fields
                    .as_ref()
                    .map(|fields| {
                        fields
                            .iter()
                            .map(|field| Field {
                                name: field.name.as_str().to_owned(),
                                kind: field.kind,
                                of: field.of.as_ref().map(|of| of.as_str().to_owned()),
                                attr_name: field.attr_name.clone(),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                limit: read.limit,
            }
        }
        ("count", Some(Item::Count(read))) => Step::Count {
            site,
            label: label(read.label.as_ref()),
            optional: read.optional,
            timeout_ms: read.timeout_ms,
            capture: capture(read.r#as.as_ref()),
            secret: read.secret,
            show: read.show,
            target: read.target.as_str().to_owned(),
        },
        ("expect", Some(Item::Comparison(comparison))) => Step::Expect {
            site,
            label: label(comparison.label.as_ref()),
            actual: comparison.actual.clone(),
            op: comparison.op,
            expected: comparison.expected.clone(),
            tol: comparison.tol.as_ref().map(|tol| tol.as_str().to_owned()),
        },
        ("expect-fields", Some(Item::ExpectFields(fields))) => Step::ExpectFields {
            site,
            label: label(fields.label.as_ref()),
            actual: fields.actual.clone(),
            rows: fields
                .fields
                .iter()
                .map(|(name, check)| Row {
                    name: name.clone(),
                    op: check.op,
                    expected: check.expected.clone(),
                    tol: check.tol.as_ref().map(|tol| tol.as_str().to_owned()),
                })
                .collect(),
        },
        ("expect-ordered", Some(Item::ExpectOrdered(ordered))) => Step::ExpectOrdered {
            site,
            label: label(ordered.label.as_ref()),
            list: ordered.list.clone(),
            asc: matches!(ordered.order, Order::Asc),
            strict: ordered.strict,
            key: ordered.key.clone(),
        },
        ("expect-same-set", Some(Item::ExpectSameSet(same))) => Step::ExpectSameSet {
            site,
            label: label(same.label.as_ref()),
            actual: same.actual.clone(),
            expected: same.expected.clone(),
        },
        _ => unimplemented(None),
    }
}

/// The child steps of a container node, includes expanded.
fn children(lowering: &Lowering<'_, '_>, at: At) -> Vec<Step> {
    let mut built = Vec::new();
    for child in lowering.forest.node(at).children.clone() {
        child_of(
            lowering,
            At {
                doc: at.doc,
                node: child,
            },
            &mut built,
        );
    }
    built
}

fn label(label: Option<&webprobe_kdl::types::Label>) -> Option<String> {
    label.map(|label| label.as_str().to_owned())
}

fn capture(capture: Option<&webprobe_kdl::types::VarName>) -> Option<String> {
    capture.map(|name| name.as_str().to_owned())
}
