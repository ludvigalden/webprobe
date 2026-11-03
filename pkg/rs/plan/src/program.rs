//! The executable program: the document lowered to a tree of contexts,
//! pages and steps, each step carrying its site. Node kinds without an
//! executor lower to [`Step::Unimplemented`], refused by name later.

use std::path::PathBuf;

use webprobe_kdl::Item;
use webprobe_kdl::Value;
use webprobe_kdl::types::{FieldKind, FileFormat, LoadState, Op, Order, Show};

use crate::lower::Lowering;
use crate::refusal::Site;
use crate::tree::{At, Scalar};

/// One comparison, the form `if` and `until` judge.
#[derive(Clone, Debug)]
pub struct Cond {
    pub site: Site,
    pub actual: Value,
    pub op: Op,
    pub expected: Value,
    pub tol: Option<String>,
    pub label: Option<String>,
}

/// One `matrix` axis: its bound name and its literal values, as each
/// cell's coordinates spell them.
#[derive(Clone, Debug)]
pub struct Axis {
    pub name: String,
    pub values: Vec<String>,
}

/// One header `param`, bound before the first step from `--set` or its
/// default.
#[derive(Clone, Debug)]
pub struct Param {
    pub site: Site,
    pub name: String,
    pub default: Option<Value>,
    pub secret: bool,
}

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
    /// `let`: one binding, from the document or interpolated.
    Let {
        site: Site,
        name: String,
        value: Value,
        secret: bool,
    },
    ConstFrom {
        site: Site,
        label: Option<String>,
        path: String,
        json_path: Option<String>,
        pattern: Option<String>,
        group: Option<u64>,
        into: String,
    },
    ReadFile {
        site: Site,
        label: Option<String>,
        path: String,
        format: FileFormat,
        into: String,
    },
    Glob {
        site: Site,
        label: Option<String>,
        pattern: String,
        into: String,
    },
    Env {
        site: Site,
        name: String,
        into: String,
        optional: bool,
    },
    /// A labelled block: no scope of its own, its label rides the step
    /// path of everything inside it.
    Group {
        site: Site,
        label: Option<String>,
        children: Vec<Step>,
    },
    If {
        site: Site,
        when: Cond,
        then: Vec<Step>,
        otherwise: Vec<Step>,
    },
    Each {
        site: Site,
        list: Value,
        item: String,
        index: Option<String>,
        limit: u64,
        /// `overflow=elide`.
        elide: bool,
        children: Vec<Step>,
    },
    Repeat {
        site: Site,
        times: u64,
        index: Option<String>,
        until: Option<Cond>,
        children: Vec<Step>,
    },
    Matrix {
        site: Site,
        label: Option<String>,
        axes: Vec<Axis>,
        children: Vec<Step>,
    },
    /// A fragment included at its site: its `input` bindings open the
    /// fragment's scope, and `as` binds the fragment's bindings as one
    /// namespace afterwards.
    Include {
        site: Site,
        export: Option<String>,
        inputs: Vec<(String, Value)>,
        children: Vec<Step>,
    },
    Print {
        site: Site,
        label: Option<String>,
        value: String,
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
/// execution needs that the verdict does not: its `base`, the `serve`
/// roots whose origins bind before the first step, and the `param`
/// records bound before the first step from `--set` or their defaults.
#[derive(Clone, Debug, Default)]
pub struct Program {
    pub base: Option<String>,
    pub serves: Vec<Serve>,
    pub params: Vec<Param>,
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
    let mut params = Vec::new();
    for start in starts {
        if lowering.forest.node(start).name == "fragment" {
            continue;
        }
        for child in lowering.forest.node(start).children.clone() {
            let at = At {
                doc: start.doc,
                node: child,
            };
            if let Some(Item::Param(param)) = lowering.forest.node(at).item {
                params.push(Param {
                    site: lowering.forest.node(at).site.clone(),
                    name: param.name.as_str().to_owned(),
                    default: param.default.clone(),
                    secret: param.secret,
                });
                continue;
            }
            child_of(lowering, at, &mut body);
        }
    }
    Program {
        base,
        serves,
        params,
        body,
    }
}

/// Append the step for one node; an `include` lowers to one step that
/// runs the fragment's body in the fragment's own scope.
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
            let inputs = include
                .inputs
                .as_ref()
                .map(|inputs| {
                    inputs
                        .iter()
                        .map(|(key, input)| (key.clone(), input.value.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let mut built = Vec::new();
            for child in lowering.forest.node(fragment).children.clone() {
                child_of(
                    lowering,
                    At {
                        doc: fragment.doc,
                        node: child,
                    },
                    &mut built,
                );
            }
            into.push(Step::Include {
                site: lowering.forest.node(at).site.clone(),
                export: include.r#as.as_ref().map(|name| name.as_str().to_owned()),
                inputs,
                children: built,
            });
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
        ("let", Some(Item::Let(let_))) => Step::Let {
            site,
            name: let_.name.as_str().to_owned(),
            value: let_.value.clone(),
            secret: let_.secret,
        },
        ("const-from", Some(Item::ConstFrom(from))) => Step::ConstFrom {
            site,
            label: label(from.label.as_ref()),
            path: from.path.as_str().to_owned(),
            json_path: from.json_path.clone(),
            pattern: from.pattern.clone(),
            group: from.group,
            into: from.r#as.as_str().to_owned(),
        },
        ("read-file", Some(Item::ReadFile(read))) => Step::ReadFile {
            site,
            label: label(read.label.as_ref()),
            path: read.path.as_str().to_owned(),
            format: read.format,
            into: read.r#as.as_str().to_owned(),
        },
        ("glob", Some(Item::Glob(glob))) => Step::Glob {
            site,
            label: label(glob.label.as_ref()),
            pattern: glob.pattern.as_str().to_owned(),
            into: glob.r#as.as_str().to_owned(),
        },
        ("env", Some(Item::EnvRead(read))) => Step::Env {
            site,
            name: read.name.clone(),
            into: read.r#as.as_str().to_owned(),
            optional: read.optional,
        },
        ("print", Some(Item::Print(print))) => Step::Print {
            site,
            label: label(print.label.as_ref()),
            value: print.value.as_str().to_owned(),
        },
        ("group", _) => Step::Group {
            site,
            label: prop_label(lowering, at),
            children: children(lowering, at),
        },
        ("if", _) => {
            let (then, otherwise) = partition_else(lowering, at);
            Step::If {
                site,
                when: raw_cond(lowering, at),
                then,
                otherwise,
            }
        }
        ("each", _) => {
            let node_each = lowering.forest.node(at);
            Step::Each {
                site,
                list: node_each.arg(0).map(value_of).unwrap_or(Value::Null),
                item: prop_text(node_each, "as").unwrap_or_default(),
                index: prop_text(node_each, "index"),
                limit: node_each
                    .prop("limit")
                    .and_then(Scalar::number)
                    .unwrap_or(0),
                elide: prop_text(node_each, "overflow").as_deref() == Some("elide"),
                children: children(lowering, at),
            }
        }
        ("repeat", _) => {
            let node_repeat = lowering.forest.node(at);
            let until = node_repeat.children.iter().find_map(|child| {
                until_cond(
                    lowering,
                    At {
                        doc: at.doc,
                        node: *child,
                    },
                )
            });
            Step::Repeat {
                site,
                times: node_repeat.arg(0).and_then(Scalar::number).unwrap_or(0),
                index: prop_text(node_repeat, "index"),
                until,
                children: children(lowering, at),
            }
        }
        ("matrix", _) => {
            let node_matrix = lowering.forest.node(at);
            let mut axes = Vec::new();
            for child in &node_matrix.children {
                let axis = lowering.forest.node(At {
                    doc: at.doc,
                    node: *child,
                });
                if axis.name != "axis" {
                    continue;
                }
                axes.push(Axis {
                    name: axis
                        .arg(0)
                        .and_then(Scalar::text)
                        .unwrap_or_default()
                        .to_owned(),
                    values: axis.args.iter().skip(1).map(spelled).collect(),
                });
            }
            Step::Matrix {
                site,
                label: prop_label(lowering, at),
                axes,
                children: children(lowering, at),
            }
        }
        _ => unimplemented(None),
    }
}

/// The `until` comparison of one child node, when it is one. The
/// child binds into its parent's field, so it carries no typed item of
/// its own and is read from its raw arguments.
fn until_cond(lowering: &Lowering<'_, '_>, at: At) -> Option<Cond> {
    let node = lowering.forest.node(at);
    if node.name != "until" {
        return None;
    }
    let op = node.arg(1).and_then(Scalar::text).and_then(op_of)?;
    Some(Cond {
        site: node.site.clone(),
        actual: node.arg(0).map(value_of).unwrap_or(Value::Null),
        op,
        expected: node.arg(2).map(value_of).unwrap_or(Value::Null),
        tol: node
            .prop("tol")
            .map(|scalar| match scalar {
                Scalar::String(text) => text.clone(),
                Scalar::Number(spelled) => spelled.clone(),
                Scalar::Bool(flag) => flag.to_string(),
                Scalar::Null => "null".to_owned(),
            })
            .filter(|tol| !tol.is_empty()),
        label: prop_label(lowering, at),
    })
}

/// An `if` node's comparison, read from its raw arguments: the node is
/// a container, so the reading types it without an item.
fn raw_cond(lowering: &Lowering<'_, '_>, at: At) -> Cond {
    let node = lowering.forest.node(at);
    let op = node
        .arg(1)
        .and_then(Scalar::text)
        .and_then(op_of)
        .unwrap_or(Op::Eq);
    Cond {
        site: node.site.clone(),
        actual: node.arg(0).map(value_of).unwrap_or(Value::Null),
        op,
        expected: node.arg(2).map(value_of).unwrap_or(Value::Null),
        tol: node
            .prop("tol")
            .map(|scalar| match scalar {
                Scalar::String(text) => text.clone(),
                Scalar::Number(spelled) => spelled.clone(),
                Scalar::Bool(flag) => flag.to_string(),
                Scalar::Null => "null".to_owned(),
            })
            .filter(|tol| !tol.is_empty()),
        label: prop_label(lowering, at),
    }
}

/// An `if` node's then branch and its `else` branch, the `else` node
/// itself left out of both.
fn partition_else(lowering: &Lowering<'_, '_>, at: At) -> (Vec<Step>, Vec<Step>) {
    let node = lowering.forest.node(at);
    let mut then = Vec::new();
    let mut otherwise = Vec::new();
    for child in &node.children {
        let child_at = At {
            doc: at.doc,
            node: *child,
        };
        let child_node = lowering.forest.node(child_at);
        if child_node.name == "else" {
            for inner in &child_node.children {
                child_of(
                    lowering,
                    At {
                        doc: at.doc,
                        node: *inner,
                    },
                    &mut otherwise,
                );
            }
        } else {
            child_of(lowering, child_at, &mut then);
        }
    }
    (then, otherwise)
}

/// One raw scalar as a document value.
fn value_of(scalar: &Scalar) -> Value {
    match scalar {
        Scalar::String(text) => Value::String(text.clone()),
        Scalar::Number(spelled) => Value::Number(spelled.clone()),
        Scalar::Bool(flag) => Value::Bool(*flag),
        Scalar::Null => Value::Null,
    }
}

/// One raw scalar as a cell coordinate spells it.
fn spelled(scalar: &Scalar) -> String {
    match scalar {
        Scalar::String(text) => text.clone(),
        Scalar::Number(spelled) => spelled.clone(),
        Scalar::Bool(flag) => flag.to_string(),
        Scalar::Null => "null".to_owned(),
    }
}

/// A node's property as text.
fn prop_text(node: &crate::tree::Node<'_>, name: &str) -> Option<String> {
    node.prop(name).and_then(Scalar::text).map(str::to_owned)
}

/// A node's `label` property.
fn prop_label(lowering: &Lowering<'_, '_>, at: At) -> Option<String> {
    prop_text(lowering.forest.node(at), "label")
}

/// The comparison operator a document spells.
fn op_of(spelled: &str) -> Option<Op> {
    Op::MEMBERS
        .iter()
        .find(|(word, _)| *word == spelled)
        .map(|(_, op)| *op)
}

/// The child steps of a container node, includes expanded. The
/// `axis` and `until` children are fields of their parents, never
/// steps of their own.
fn children(lowering: &Lowering<'_, '_>, at: At) -> Vec<Step> {
    let mut built = Vec::new();
    for child in lowering.forest.node(at).children.clone() {
        let child_at = At {
            doc: at.doc,
            node: child,
        };
        let name = lowering.forest.node(child_at).name.as_str();
        if name == "axis" || name == "until" {
            continue;
        }
        child_of(lowering, child_at, &mut built);
    }
    built
}

fn label(label: Option<&webprobe_kdl::types::Label>) -> Option<String> {
    label.map(|label| label.as_str().to_owned())
}

fn capture(capture: Option<&webprobe_kdl::types::VarName>) -> Option<String> {
    capture.map(|name| name.as_str().to_owned())
}
