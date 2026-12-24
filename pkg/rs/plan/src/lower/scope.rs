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
    /// A list accumulated across the iterations of a loop by `list …
    /// append-to=`: the read that first wrote it, and the loop that
    /// owns it (the outermost `repeat` or `each` around that read).
    Appended(At, At),
}

/// A loop the walk is inside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loop {
    /// `repeat` or `each`: an iteration.
    Iteration,
    /// `retry-until`: a poll of one state, not an iteration.
    Poll,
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
    /// The loops around the node being walked, outermost first, each
    /// with the index of the frame it stands in and its own site.
    loops: Vec<(Loop, usize, At)>,
    inputs: HashMap<At, BTreeSet<String>>,
    pending: Vec<At>,
}

pub(super) fn check(lowering: &mut Lowering<'_, '_>) -> Result<(), LowerError> {
    let mut walker = Walker {
        lowering,
        frames: Vec::new(),
        loops: Vec::new(),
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
        let saved_loops = std::mem::take(&mut self.loops);
        self.frames.push(Frame {
            fragment: true,
            ..Frame::default()
        });
        let children = self.lowering.forest.node(fragment).children.clone();
        self.body(fragment.doc, &children)?;
        let frame = self.frames.pop().unwrap_or_default();
        self.frames = saved;
        self.loops = saved_loops;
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
                self.enter(Loop::Poll, at);
                self.frames.push(Frame::default());
                self.body(at.doc, &children)?;
                let frame = self.frames.pop().unwrap_or_default();
                self.loops.pop();
                // The poll whose `until` held ran its whole body, so what
                // it bound is bound after the loop; an exhausted bound is
                // a step error, so nothing after it runs.
                self.escape(frame, None);
            }
            "each" => {
                self.uses(at);
                self.each_source(at);
                self.enter(Loop::Iteration, at);
                self.frames.push(Frame::default());
                if let Some(item) = node.prop("as").and_then(Scalar::text).map(str::to_owned) {
                    self.bind(at, &item, Held::LoopItem);
                }
                if let Some(index) = node.prop("index").and_then(Scalar::text).map(str::to_owned) {
                    self.bind(at, &index, Held::Value);
                }
                self.body(at.doc, &children)?;
                self.frames.pop();
                self.loops.pop();
            }
            "repeat" => {
                self.uses(at);
                self.enter(Loop::Iteration, at);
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
                self.loops.pop();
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
                self.appends(at);
                self.binds(at);
            }
        }
        Ok(())
    }

    /// Note a loop about to open: its body's frame will stand one above
    /// the frame it is entered from.
    fn enter(&mut self, kind: Loop, site: At) {
        let at = self.frames.len().saturating_sub(1);
        self.loops.push((kind, at, site));
    }

    /// `list … append-to=NAME`: the read stands in a `repeat` or an
    /// `each`, binds NAME once, in the scope around the outermost loop
    /// it is in (so the accumulation outlives every loop frame and is
    /// visible after the loop), and shares its fields and its bound
    /// with every other read appending to NAME. Anything else bound
    /// under NAME is a rebinding.
    fn appends(&mut self, at: At) {
        let node = self.lowering.forest.node(at);
        if node.name != "list" {
            return;
        }
        let Some(name) = node
            .prop("append-to")
            .and_then(Scalar::text)
            .map(str::to_owned)
        else {
            return;
        };
        if matches!(node.item, Some(Item::ListRead(list)) if list.fields.is_none()) {
            self.lowering.refuse(
                Code::AppendShape,
                at,
                format!(
                    "`list … append-to={name}` has no `field` rows: an accumulation holds records, not live element handles"
                ),
            );
        }
        // The accumulation belongs to the outermost `repeat` or `each`
        // around the read: it outlives every iteration of that loop and
        // is recorded once, when that loop ends. A `retry-until` between
        // the read and that loop would re-run the read on every poll of
        // one state, so the rows would be appended again and again.
        let outermost = self
            .loops
            .iter()
            .position(|(kind, _, _)| *kind == Loop::Iteration);
        let Some(owner) = outermost else {
            self.lowering.refuse(
                Code::AppendOutsideLoop,
                at,
                format!(
                    "`list … append-to={name}` accumulates across iterations, but it stands in no `repeat` or `each`"
                ),
            );
            return;
        };
        if self.loops[owner + 1..]
            .iter()
            .any(|(kind, _, _)| *kind == Loop::Poll)
        {
            self.lowering.refuse(
                Code::AppendOutsideLoop,
                at,
                format!(
                    "`list … append-to={name}` stands in a `retry-until` inside the loop that would own the accumulation, and a `retry-until` polls one state and does not iterate"
                ),
            );
            return;
        }
        let (_, frame, owner) = self.loops[owner];
        match self.lookup(&name).map(|binding| binding.held) {
            None => {
                let frame = frame.min(self.frames.len().saturating_sub(1));
                self.frames[frame].names.insert(
                    name,
                    Binding {
                        definite: true,
                        held: Held::Appended(at, owner),
                    },
                );
            }
            Some(Held::Appended(first, first_owner)) => {
                if first_owner == owner {
                    self.same_accumulation(at, first, &name);
                } else {
                    self.lowering.refuse(
                        Code::AppendOwnerSplit,
                        at,
                        format!(
                            "`append-to={name}` is also appended by the read at line {}, which stands in another loop: every read appending to one name must stand in the same outermost `repeat` or `each`, so the accumulation is recorded once",
                            self.lowering.forest.node(first).site.line
                        ),
                    );
                }
            }
            Some(_) => self.lowering.refuse(
                Code::Rebinding,
                at,
                format!("`append-to={name}` names a binding that is already bound in this scope or an enclosing one, and is not an accumulation"),
            ),
        }
    }

    /// The reads appending to one name yield one shape under one bound.
    fn same_accumulation(&mut self, at: At, first: At, name: &str) {
        if at == first {
            return;
        }
        let fields = |walker: &Self, at: At| -> BTreeSet<String> {
            let forest = walker.lowering.forest;
            forest
                .node(at)
                .children
                .iter()
                .map(|child| &forest.docs[at.doc].nodes[*child])
                .filter(|child| child.name == "field")
                .filter_map(|child| child.arg(0).and_then(Scalar::text).map(str::to_owned))
                .collect()
        };
        let (mine, theirs) = (fields(self, at), fields(self, first));
        if mine != theirs {
            let spell = |set: &BTreeSet<String>| set.iter().cloned().collect::<Vec<_>>().join(", ");
            self.lowering.refuse(
                Code::AppendShape,
                at,
                format!(
                    "`append-to={name}` rows have the fields ({}), but the read at line {} \
                     appends the fields ({}) to the same name",
                    spell(&mine),
                    self.lowering.forest.node(first).site.line,
                    spell(&theirs)
                ),
            );
        }
        let bound = |walker: &Self, at: At| {
            let node = walker.lowering.forest.node(at);
            (
                node.prop("append-limit").and_then(Scalar::number),
                node.prop("append-overflow")
                    .and_then(Scalar::text)
                    .unwrap_or("fail")
                    .to_owned(),
            )
        };
        let secrecy = |walker: &Self, at: At| {
            let node = walker.lowering.forest.node(at);
            (
                matches!(node.prop("secret"), Some(Scalar::Bool(true))),
                match node.prop("save") {
                    Some(Scalar::Bool(save)) => Some(*save),
                    _ => None,
                },
            )
        };
        if secrecy(self, at) != secrecy(self, first) {
            self.lowering.refuse(
                Code::AppendBoundMismatch,
                at,
                format!(
                    "`append-to={name}` declares a different `secret=` or `save=` than the read at line {}: one accumulation is one capture, secret or not and saved or not",
                    self.lowering.forest.node(first).site.line
                ),
            );
        }
        if bound(self, at) != bound(self, first) {
            self.lowering.refuse(
                Code::AppendBoundMismatch,
                at,
                format!(
                    "`append-to={name}` declares a different `append-limit=` or \
                     `append-overflow=` than the read at line {}",
                    self.lowering.forest.node(first).site.line
                ),
            );
        }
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

    /// A check whose first value is the bare name of one that is bound
    /// compares the name's own letters, whatever was read.
    fn bare_operand(&mut self, at: At) {
        let node = self.lowering.forest.node(at);
        if !matches!(node.name.as_str(), "expect" | "if" | "until") {
            return;
        }
        let text = |index| node.arg(index).and_then(Scalar::text);
        let Some(name) = text(0).map(str::to_owned) else {
            return;
        };
        if text(2).is_some_and(|text| text.contains("${")) {
            return;
        }
        let why = if self.lookup(&name).is_some() {
            format!("{name:?} is plain text, no reference: write \"${{{name}}}\"")
        } else if matches!(name.as_str(), "url" | "title") {
            // A read's own name, written for what it binds.
            format!(
                "{name:?} is plain text, not the page's: read it with `{name} as=x` and write \"${{x}}\""
            )
        } else {
            return;
        };
        self.lowering.refuse(Code::InterpolationMalformed, at, why);
    }

    /// Resolve every reference the node's own scalars hold.
    fn uses(&mut self, at: At) {
        let node = self.lowering.forest.node(at);
        if node.name == "import" {
            return;
        }
        self.record_operands(at);
        self.bare_operand(at);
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

    /// A check that compares a list's items over a `list` read whose items
    /// it cannot: without a `field` they hold nothing, and with one they are
    /// records, which equal no value of `contains-any`.
    fn item_operands(&mut self, at: At) {
        let node = self.lowering.forest.node(at);
        let (check, operands) = match node.name.as_str() {
            "expect" | "if" | "until"
                if node.arg(1).and_then(Scalar::text) == Some("contains-any") =>
            {
                ("contains-any", [node.arg(0), node.arg(2)])
            }
            "expect-same-set" => ("expect-same-set", [node.arg(0), node.arg(1)]),
            "expect-ordered" => ("expect-ordered", [node.arg(0), None]),
            _ => return,
        };
        let names: Vec<String> = operands
            .into_iter()
            .flatten()
            .filter_map(Scalar::text)
            .filter_map(|text| text.strip_prefix("${")?.strip_suffix('}'))
            .map(str::to_owned)
            .collect();
        for name in names {
            let message = match self.lookup(&name).map(|binding| binding.held) {
                Some(Held::Handles) => format!(
                    "`${{{name}}}` is a `list` with no `field`, whose items hold nothing for \
                     `{check}` to compare; name what to read of each (`field \"label\" text`)"
                ),
                Some(Held::List(read) | Held::Appended(read, _))
                    if check == "contains-any"
                        && self.lowering.forest.node(read).name == "list" =>
                {
                    format!(
                        "`${{{name}}}` is a list of records, which `contains-any` cannot compare; \
                         judge one of their fields in an `each`, or read the values alone \
                         (`html … all=#true`)"
                    )
                }
                _ => continue,
            };
            self.lowering.refuse(Code::ListCompareMode, at, message);
        }
    }

    /// A scalar operator over a bare record or list reference: the
    /// comparison can never hold or fail, only err, so it is refused
    /// here, before the lease.
    fn record_operands(&mut self, at: At) {
        self.item_operands(at);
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
                Some(held @ (Held::List(_) | Held::Handles | Held::Appended(..))) => {
                    let verb = match held {
                        Held::List(read) | Held::Appended(read, _) => {
                            self.lowering.forest.node(read).name.clone()
                        }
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
        "fetch" => "status, url, path, rel, sha256, bytes, and headers".to_owned(),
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
            | "wait-text"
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
