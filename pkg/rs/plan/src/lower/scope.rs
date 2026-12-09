//! Variable resolution: scopes, definite assignment, single assignment,
//! fragment hygiene and handle loops, checked statically.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use webprobe_kdl::Item;

use super::{LowerError, Lowering};
use crate::locator::{self, Locator};
use crate::refusal::Code;
use crate::template;
use crate::tree::{At, Scalar};

/// What a binding holds, as far as the plan can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    Value,
    /// A list read with no fields: live element handles.
    Handles,
    /// An `each` loop variable.
    LoopItem,
    /// A session segment's persisted name, seeded as a `param`: a
    /// `set` may rebind it, nothing else may.
    Persisted,
    /// One record, whatever the page answers: the read at this site
    /// always binds fields, never a scalar.
    Record(At),
    /// A list of rows, whatever the page answers, from the read at
    /// this site.
    List(At),
}

#[derive(Clone, Copy, Debug)]
struct Binding {
    definite: bool,
    held: Held,
}

/// One scope: the names bound in it. A fragment scope binds a name it
/// has not seen as one of its inputs instead of refusing it.
#[derive(Default)]
struct Frame {
    names: BTreeMap<String, Binding>,
    fragment: bool,
    inputs: BTreeSet<String>,
}

struct Walker<'l, 'f, 'r> {
    lowering: &'l mut Lowering<'f, 'r>,
    frames: Vec<Frame>,
    inputs: HashMap<At, BTreeSet<String>>,
    pending: Vec<At>,
}

pub(super) fn check(lowering: &mut Lowering<'_, '_>) -> Result<(), LowerError> {
    let mut walker = Walker {
        lowering,
        frames: Vec::new(),
        inputs: HashMap::new(),
        pending: Vec::new(),
    };
    let fragments: Vec<At> = (0..walker.lowering.forest.docs.len())
        .flat_map(|doc| {
            let forest = walker.lowering.forest;
            forest.docs[doc]
                .roots
                .iter()
                .filter(move |node| forest.docs[doc].nodes[**node].name == "fragment")
                .map(move |node| At { doc, node: *node })
        })
        .collect();
    for fragment in fragments {
        walker.fragment(fragment)?;
    }
    if let Some(probe) = walker.lowering.probe() {
        walker.probe(probe)?;
    }
    Ok(())
}

impl Walker<'_, '_, '_> {
    /// A fragment's inputs: the names it reads without binding them.
    fn fragment(&mut self, fragment: At) -> Result<BTreeSet<String>, LowerError> {
        if let Some(inputs) = self.inputs.get(&fragment) {
            return Ok(inputs.clone());
        }
        if self.pending.contains(&fragment) {
            // A cycle, refused where includes are expanded.
            return Ok(BTreeSet::new());
        }
        self.pending.push(fragment);
        let saved = std::mem::take(&mut self.frames);
        self.frames.push(Frame {
            fragment: true,
            ..Frame::default()
        });
        let children = self.lowering.forest.node(fragment).children.clone();
        self.body(fragment.doc, &children)?;
        let frame = self.frames.pop().unwrap_or_default();
        self.frames = saved;
        self.pending.pop();
        self.inputs.insert(fragment, frame.inputs.clone());
        Ok(frame.inputs)
    }

    fn probe(&mut self, probe: At) -> Result<(), LowerError> {
        self.frames.push(Frame::default());
        let children = self.lowering.forest.node(probe).children.clone();
        // Header params and served roots are visible to the whole probe,
        // the header included.
        for child in &children {
            let at = At {
                doc: probe.doc,
                node: *child,
            };
            let node = self.lowering.forest.node(at);
            let name = match node.name.as_str() {
                "param" => node.arg(0).and_then(Scalar::text),
                "serve" => node.prop("as").and_then(Scalar::text),
                _ => None,
            };
            if let Some(name) = name.map(str::to_owned) {
                let held = if self.lowering.segment && node.name == "param" {
                    Held::Persisted
                } else {
                    Held::Value
                };
                self.bind(at, &name, held);
            }
        }
        for child in children {
            let at = At {
                doc: probe.doc,
                node: child,
            };
            if matches!(
                self.lowering.forest.node(at).name.as_str(),
                "param" | "serve"
            ) {
                self.uses(at);
            } else {
                self.node(at)?;
            }
        }
        self.frames.pop();
        Ok(())
    }

    fn body(&mut self, doc: usize, children: &[usize]) -> Result<(), LowerError> {
        let (until, rest): (Vec<usize>, Vec<usize>) = children
            .iter()
            .partition(|child| self.lowering.forest.docs[doc].nodes[**child].name == "until");
        for child in rest {
            self.node(At { doc, node: child })?;
        }
        // An exit condition is judged after the body it closes.
        for child in until {
            self.uses(At { doc, node: child });
        }
        Ok(())
    }

    fn node(&mut self, at: At) -> Result<(), LowerError> {
        let node = self.lowering.forest.node(at);
        let name = node.name.clone();
        let children = node.children.clone();
        match name.as_str() {
            "context" => {
                self.uses(at);
                self.frames.push(Frame::default());
                self.body(at.doc, &children)?;
                self.frames.pop();
            }
            "retry-until" => {
                self.uses(at);
                self.frames.push(Frame::default());
                self.body(at.doc, &children)?;
                let frame = self.frames.pop().unwrap_or_default();
                // The poll whose `until` held ran its whole body, so what
                // it bound is bound after the loop; an exhausted bound is
                // a step error, so nothing after it runs.
                self.escape(frame, None);
            }
            "each" => {
                self.uses(at);
                self.each_source(at);
                self.frames.push(Frame::default());
                if let Some(item) = node.prop("as").and_then(Scalar::text).map(str::to_owned) {
                    self.bind(at, &item, Held::LoopItem);
                }
                if let Some(index) = node.prop("index").and_then(Scalar::text).map(str::to_owned) {
                    self.bind(at, &index, Held::Value);
                }
                self.body(at.doc, &children)?;
                self.frames.pop();
            }
            "repeat" => {
                self.uses(at);
                self.frames.push(Frame::default());
                let index = node.prop("index").and_then(Scalar::text).map(str::to_owned);
                if let Some(index) = &index {
                    self.bind(at, index, Held::Value);
                }
                let until = children
                    .iter()
                    .any(|child| self.lowering.forest.docs[at.doc].nodes[*child].name == "until");
                self.body(at.doc, &children)?;
                let frame = self.frames.pop().unwrap_or_default();
                // With an `until`, the pass it held after is the loop's
                // result, as for `retry-until`; the index stays the
                // loop's own. Without one no pass is distinguished, and
                // the body stays scoped.
                if until {
                    self.escape(frame, index.as_deref());
                }
            }
            "matrix" => {
                self.uses(at);
                self.frames.push(Frame::default());
                for child in &children {
                    let axis = At {
                        doc: at.doc,
                        node: *child,
                    };
                    let axis_node = self.lowering.forest.node(axis);
                    if axis_node.name == "axis" {
                        self.uses(axis);
                        if let Some(name) =
                            axis_node.arg(0).and_then(Scalar::text).map(str::to_owned)
                        {
                            self.bind(axis, &name, Held::Value);
                        }
                    }
                }
                let rest: Vec<usize> = children
                    .iter()
                    .copied()
                    .filter(|child| self.lowering.forest.docs[at.doc].nodes[*child].name != "axis")
                    .collect();
                self.body(at.doc, &rest)?;
                self.frames.pop();
            }
            "if" => self.branches(at, &children)?,
            "include" => self.include(at)?,
            "import" => {}
            _ => {
                self.uses(at);
                // Children (page, group, in-frame, response, download, and
                // the sub-nodes of a record) share the enclosing scope.
                self.body(at.doc, &children)?;
                self.binds(at);
            }
        }
        Ok(())
    }

    /// `if`/`else` share the enclosing scope; a name bound in only one
    /// branch may be unbound after it.
    fn branches(&mut self, at: At, children: &[usize]) -> Result<(), LowerError> {
        self.uses(at);
        let (otherwise, then): (Vec<usize>, Vec<usize>) = children
            .iter()
            .partition(|child| self.lowering.forest.docs[at.doc].nodes[**child].name == "else");
        self.frames.push(Frame::default());
        self.body(at.doc, &then)?;
        let then = self.frames.pop().unwrap_or_default();
        self.frames.push(Frame::default());
        for branch in &otherwise {
            let branch = At {
                doc: at.doc,
                node: *branch,
            };
            let inner = self.lowering.forest.node(branch).children.clone();
            self.body(at.doc, &inner)?;
        }
        let other = self.frames.pop().unwrap_or_default();
        for (name, binding) in &then.names {
            let definite = binding.definite && other.names.get(name).is_some_and(|b| b.definite);
            self.top().names.insert(
                name.clone(),
                Binding {
                    definite,
                    held: binding.held,
                },
            );
        }
        for (name, binding) in &other.names {
            self.top().names.entry(name.clone()).or_insert(Binding {
                definite: false,
                held: binding.held,
            });
        }
        for frame in [then, other] {
            self.inherit_inputs(frame.inputs);
        }
        Ok(())
    }

    /// An include supplies exactly the fragment's inputs and binds its
    /// export record.
    fn include(&mut self, at: At) -> Result<(), LowerError> {
        self.uses(at);
        for child in self.lowering.forest.node(at).children.clone() {
            self.uses(At {
                doc: at.doc,
                node: child,
            });
        }
        if let Some(Item::Include(include)) = self.lowering.forest.node(at).item {
            let fragment = self.lowering.fragment_of(&include.fragment)?;
            let wanted = self.fragment(fragment)?;
            let given: BTreeSet<String> = include
                .inputs
                .as_ref()
                .map(|inputs| inputs.iter().map(|(key, _)| key.clone()).collect())
                .unwrap_or_default();
            let written = include.fragment.written().to_owned();
            for missing in wanted.difference(&given) {
                self.lowering.refuse(
                    Code::IncludeInputMissing,
                    at,
                    format!(
                        "`include {written}` does not supply `{missing}`, which the fragment reads"
                    ),
                );
            }
            for extra in given.difference(&wanted) {
                self.lowering.refuse(
                    Code::IncludeInputExtra,
                    at,
                    format!(
                        "`include {written}` supplies `{extra}`, which the fragment never reads"
                    ),
                );
            }
        }
        self.binds(at);
        Ok(())
    }

    /// `each` iterates a value; a list of live element handles is refused.
    fn each_source(&mut self, at: At) {
        let list = self
            .lowering
            .forest
            .node(at)
            .arg(0)
            .and_then(Scalar::text)
            .map(str::to_owned);
        let Some(refs) = list.and_then(|text| template::references(&text).ok()) else {
            return;
        };
        for reference in refs {
            if let Some(binding) = self.lookup(&reference.name)
                && binding.held == Held::Handles
            {
                self.lowering.refuse(
                    Code::EachHandle,
                    at,
                    format!(
                        "`each` over `{}`, a list of live element handles, is not admitted",
                        reference.name
                    ),
                );
            }
        }
    }

    /// Resolve every reference the node's own scalars hold.
    fn uses(&mut self, at: At) {
        let node = self.lowering.forest.node(at);
        if node.name == "import" {
            return;
        }
        self.record_operands(at);
        let texts: Vec<String> = node
            .args
            .iter()
            .chain(
                node.props
                    .iter()
                    .filter(|(key, _)| key != "as" && key != "index")
                    .map(|(_, value)| value),
            )
            .filter_map(Scalar::text)
            .map(str::to_owned)
            .collect();
        for text in texts {
            match template::references(&text) {
                Ok(refs) => {
                    for reference in refs {
                        self.resolve(at, &reference.name);
                    }
                }
                Err((code, message)) => self.lowering.refuse(code, at, message),
            }
            if let Ok(Locator::Variable(name)) = locator::parse(&text)
                && self
                    .lookup(&name)
                    .is_some_and(|binding| binding.held == Held::LoopItem)
                && text.starts_with("${")
                && is_locator_slot(&self.lowering.forest.node(at).name)
            {
                self.lowering.refuse(
                    Code::EachHandle,
                    at,
                    format!("`${{{name}}}` uses an `each` item as a live element handle"),
                );
            }
        }
    }

    fn resolve(&mut self, at: At, name: &str) {
        match self.lookup(name) {
            Some(binding) if binding.definite => {}
            Some(_) => self.lowering.refuse(
                Code::UnboundVariable,
                at,
                format!("`{name}` is bound in only some branches before this use"),
            ),
            None => {
                if let Some(frame) = self.frames.iter_mut().rev().find(|frame| frame.fragment) {
                    frame.inputs.insert(name.to_owned());
                    frame.names.insert(
                        name.to_owned(),
                        Binding {
                            definite: true,
                            held: Held::Value,
                        },
                    );
                } else {
                    self.lowering.refuse(
                        Code::UnboundVariable,
                        at,
                        format!("`{name}` is not bound before this use"),
                    );
                }
            }
        }
    }

    /// The names a node binds once it has run.
    fn binds(&mut self, at: At) {
        let node = self.lowering.forest.node(at);
        let name = node.name.clone();
        let bound = match name.as_str() {
            "let" | "set" => node.arg(0),
            "field" | "axis" | "param" | "serve" => None,
            _ => node.prop("as"),
        };
        let Some(bound) = bound.and_then(Scalar::text).map(str::to_owned) else {
            return;
        };
        let held = match node.item {
            Some(Item::ListRead(list)) if list.fields.is_none() => Held::Handles,
            _ if record_fields(self.lowering, at).is_some() => Held::Record(at),
            _ if list_read(self.lowering, at) => Held::List(at),
            _ => Held::Value,
        };
        self.bind(at, &bound, held);
    }

    /// A scalar operator over a bare record or list reference: the
    /// comparison can never hold or fail, only err, so it is refused
    /// here, before the lease.
    fn record_operands(&mut self, at: At) {
        let node = self.lowering.forest.node(at);
        if !matches!(node.name.as_str(), "expect" | "if" | "until") {
            return;
        }
        let op = node.arg(1).and_then(Scalar::text).unwrap_or("").to_owned();
        if matches!(op.as_str(), "count-eq" | "contains-any" | "in") {
            return;
        }
        let operands: Vec<String> = [node.arg(0), node.arg(2)]
            .into_iter()
            .flatten()
            .filter_map(Scalar::text)
            .map(str::to_owned)
            .collect();
        for operand in operands {
            let Some(name) = operand
                .strip_prefix("${")
                .and_then(|rest| rest.strip_suffix('}'))
            else {
                continue;
            };
            let message = match self.lookup(name).map(|binding| binding.held) {
                Some(Held::Record(read)) => {
                    let verb = self.lowering.forest.node(read).name.clone();
                    let fields = record_fields(self.lowering, read).unwrap_or_default();
                    format!(
                        "`${{{name}}}` is the record a `{verb}` read binds, which `{op}` cannot \
                         compare; compare one of its fields ({fields}) as `${{{name}.<field>}}`, \
                         or the whole record under `expect-fields`"
                    )
                }
                Some(held @ (Held::List(_) | Held::Handles)) => {
                    let verb = match held {
                        Held::List(read) => self.lowering.forest.node(read).name.clone(),
                        _ => "list".to_owned(),
                    };
                    format!(
                        "`${{{name}}}` is the list a `{verb}` read binds, which `{op}` cannot \
                         compare; a list compares under `count-eq` and `contains-any`, or \
                         compare its length `${{{name}.count}}` or one row `${{{name}[0]}}`"
                    )
                }
                _ => continue,
            };
            self.lowering.refuse(Code::ListCompareMode, at, message);
        }
    }

    fn bind(&mut self, at: At, name: &str, held: Held) {
        // A `set` overwrites a persisted session name, once per segment:
        // the seed is replaced, so a second `set` of it is a rebinding.
        let resets = self.lowering.forest.node(at).name == "set";
        if resets
            && let Some(frame) = self.frames.first_mut()
            && frame
                .names
                .get(name)
                .is_some_and(|binding| binding.held == Held::Persisted)
        {
            frame.names.remove(name);
        }
        if self.lookup(name).is_some() {
            self.lowering.refuse(
                Code::Rebinding,
                at,
                format!("`{name}` is already bound in this scope or an enclosing one"),
            );
            return;
        }
        let binding = Binding {
            definite: true,
            held,
        };
        // A `set` binds at the probe's own level wherever it stands, the
        // level a session carries to its later commands.
        if resets && let Some(frame) = self.frames.first_mut() {
            frame.names.insert(name.to_owned(), binding);
            return;
        }
        self.top().names.insert(name.to_owned(), binding);
    }

    /// Bind a closed loop frame's names in the enclosing scope, but
    /// `skip`. A name the enclosing scopes already hold was refused as a
    /// rebinding where the loop bound it, so it is left as it was.
    fn escape(&mut self, frame: Frame, skip: Option<&str>) {
        for (name, binding) in frame.names {
            if Some(name.as_str()) == skip || self.lookup(&name).is_some() {
                continue;
            }
            self.top().names.insert(name, binding);
        }
    }

    fn lookup(&self, name: &str) -> Option<Binding> {
        self.frames
            .iter()
            .rev()
            .find_map(|frame| frame.names.get(name).copied())
    }

    fn top(&mut self) -> &mut Frame {
        if self.frames.is_empty() {
            self.frames.push(Frame::default());
        }
        let last = self.frames.len() - 1;
        &mut self.frames[last]
    }

    /// A branch frame's discovered inputs belong to the fragment around it.
    fn inherit_inputs(&mut self, inputs: BTreeSet<String>) {
        if let Some(frame) = self.frames.iter_mut().rev().find(|frame| frame.fragment) {
            frame.inputs.extend(inputs);
        }
    }
}

/// The fields of the one record a read binds, spelled for a message,
/// when the read always binds one: never for a read that may bind a
/// list (`all=#true`), a scalar or nothing at all.
fn record_fields(lowering: &Lowering<'_, '_>, at: At) -> Option<String> {
    let node = lowering.forest.node(at);
    let all = matches!(node.prop("all"), Some(Scalar::Bool(true)));
    Some(match node.name.as_str() {
        "cls" => "cls".to_owned(),
        "box" if !all => "x, y, width, height".to_owned(),
        "overflow-x" => "scroll-width, client-width, scroll-height, client-height".to_owned(),
        "hit-test" => "tag, id, testid, text".to_owned(),
        "natural" => "width, height".to_owned(),
        "http" => "status, url, body, headers, and json for a JSON body".to_owned(),
        "response" => "status, url, body".to_owned(),
        "style" if !all => match node.item {
            Some(Item::StyleRead(read)) if !read.props.is_empty() => read.props.join(", "),
            _ => "the properties it reads".to_owned(),
        },
        _ => return None,
    })
}

/// Whether a read always binds a list of rows, however many the page
/// answers: `list` with fields (`list` without them binds handles),
/// `storage`, `console`, `stability`, the audits, `cookies` without a
/// name, and the `all=#true` forms of `html`, `style` and `box`.
fn list_read(lowering: &Lowering<'_, '_>, at: At) -> bool {
    let node = lowering.forest.node(at);
    let all = matches!(node.prop("all"), Some(Scalar::Bool(true)));
    match node.name.as_str() {
        "list" | "storage" | "console" | "stability" | "axe" | "lighthouse" => true,
        "cookies" => node.prop("name").is_none() && node.arg(0).is_none(),
        "html" | "style" | "box" => all,
        _ => false,
    }
}

/// Nodes whose first argument or target is a locator.
fn is_locator_slot(name: &str) -> bool {
    matches!(
        name,
        "click"
            | "fill"
            | "hover"
            | "focus"
            | "check"
            | "uncheck"
            | "tap"
            | "scroll"
            | "select"
            | "upload"
            | "mouse-path"
            | "wheel"
            | "set-attr"
            | "remove-attr"
            | "wait"
            | "text"
            | "html"
            | "value"
            | "attr"
            | "list"
            | "count"
            | "style"
            | "box"
            | "natural"
            | "in-frame"
            | "expect-focused"
            | "screenshot"
            | "remove"
            | "hide"
    )
}
