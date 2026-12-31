//! Session segments: wrapper, typed-op lowering, top-level rules.

/// The nodes a segment's top level may not hold: the probe header
/// is fixed at `init`, and a segment-level `matrix` has no whole-run
/// plan.
pub const FORBIDDEN: [&str; 15] = [
    "probe",
    "class",
    "purpose",
    "capture-storage",
    "wait-cap",
    "base",
    "root",
    "guard",
    "timeout",
    "param",
    "serve",
    "reserve",
    "forbid",
    "har",
    "matrix",
];

/// The nodes a segment's top level may hold directly under the implicit
/// probe: the probe-body vocabulary minus the forbidden headers. A
/// `context` block stands at the probe level, never inside the implicit
/// `page` the bare page-level steps wrap into.
pub const PROBE_LEVEL: [&str; 12] = [
    "allow-hosts",
    "import",
    "context",
    "page",
    "let",
    "set",
    "const-from",
    "read-file",
    "glob",
    "env",
    "secret",
    "print",
];

/// Where the steps of a segment that leads with `allow-hosts` begin, as
/// a byte offset (0 when it leads with none): [`wrap`] keeps what stands
/// before it at the probe level, so that the hosts are fixed before any
/// step.
///
/// # Errors
///
/// A sentence when an `allow-hosts` stands at the top level after
/// another node.
pub fn leading_allow_hosts(segment: &str) -> Result<usize, String> {
    let mut parser = kdlith_parse::Parser::new(segment);
    let mut depth = 0_usize;
    let mut led = false;
    let mut steps = None;
    while let Ok(Some(event)) = parser.next_event() {
        match event.item {
            kdlith_parse::Event::Node { name, .. } => {
                if depth == 0 {
                    if &*name != "allow-hosts" {
                        steps.get_or_insert(event.span.start as usize);
                    } else if steps.is_some() {
                        return Err(
                            "`allow-hosts` leads a segment: it fixes the hosts before any step"
                                .to_owned(),
                        );
                    } else {
                        led = true;
                    }
                }
                depth += 1;
            }
            kdlith_parse::Event::End => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(if led {
        steps.unwrap_or(segment.len())
    } else {
        0
    })
}

/// The implicit page, as [`wrap`] opens it before a segment's steps.
const PAGE: &str = "page \"main\" { ";

/// A segment inside the implicit probe, and where its own text stands
/// there. The wrapper adds no line before the segment's own, so a line is
/// the segment's wherever it is told, and only a column may be moved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wrapped {
    text: String,
    /// The characters the wrapper puts before the segment's first line.
    header: u32,
    /// The line and column of the segment an implicit page opens at,
    /// where it opens amid the segment.
    opened: Option<(u32, u32)>,
    /// The place just after the segment's last character.
    end: (u32, u32),
}

impl Wrapped {
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The segment's own line and column of a wrapped place. A place in
    /// the wrapper's text is told at the nearest one of the segment: a
    /// block the segment leaves open, or closes once too often, is one.
    pub fn place(&self, line: u32, column: u32) -> (u32, u32) {
        if line > self.end.0 {
            return self.end;
        }
        let column = if line == 1 {
            column.saturating_sub(self.header).max(1)
        } else {
            column
        };
        match self.opened {
            Some((at, from)) if line == at && column > from => {
                (line, column.saturating_sub(PAGE.len() as u32).max(from))
            }
            _ => (line, column),
        }
    }
}

/// The line and column just after `text`, lines broken as KDL breaks
/// them and columns counted in characters, as the reader's are.
fn after(text: &str) -> (u32, u32) {
    let end = kdlith_diagnostic::ByteSpan::new(text.len() as u32, text.len() as u32);
    let at = kdlith_parse::locate(text, end).start;
    (at.line, at.column)
}

/// Wrap one segment's text as the body of the implicit probe the
/// session owns. Every session binding becomes a header `param`, so the
/// scope checker sees the names as bound (use-before-binding and
/// rebinding across commands are its refusals), and a segment of bare
/// page-level steps runs inside the session's default `page`.
///
/// `steps` is where the steps of a segment that leads with `allow-hosts`
/// begin ([`leading_allow_hosts`]): with an implicit page the text before
/// them stays at the probe level and the page opens right before the
/// first. Whatever the wrapper adds before the segment stands on the
/// segment's first line, so every line keeps its number.
pub fn wrap(segment: &str, bindings: &[String], implicit_page: bool, steps: usize) -> Wrapped {
    let mut text = String::from("probe \"session\" { ");
    for name in bindings {
        text.push_str("param \"");
        text.push_str(name);
        text.push_str("\"; ");
    }
    // An offset that is no character boundary hoists nothing: the
    // `allow-hosts` then stands inside the page, which vet refuses.
    let hoisted = segment
        .split_at_checked(steps)
        .filter(|_| implicit_page && steps > 0);
    if implicit_page && hoisted.is_none() {
        text.push_str(PAGE);
    }
    let header = text.chars().count() as u32;
    let opened = hoisted.map(|(hosts, _)| after(hosts));
    match hoisted {
        Some((hosts, rest)) => {
            for part in [hosts, PAGE, rest] {
                text.push_str(part);
            }
        }
        None => text.push_str(segment),
    }
    text.push_str(if implicit_page { "\n}\n" } else { "\n" });
    text.push('}');
    Wrapped {
        text,
        header,
        opened,
        end: after(segment.trim_end()),
    }
}

/// How one schema field of a node is spelled in KDL: a positional
/// argument at `arg` or a `property=` named entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldBinding {
    /// The field's own name, kebab-case as the schema writes it.
    pub field: String,
    /// The argument position, when the field is positional.
    pub arg: Option<usize>,
    /// The property spelling, when the field is a property.
    pub property: Option<String>,
}

/// A typed op's value, before it is spelled as a KDL literal.
#[derive(Clone, Debug, PartialEq)]
pub enum OpValue {
    Str(String),
    Int(i64),
    Bool(bool),
}

/// Why one typed op cannot be lowered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpError {
    UnknownNode(String),
    UnknownField { node: String, field: String },
    NotAProperty { node: String, field: String },
    WrongValue { node: String, field: String },
    MisplacedChildren { node: String },
    EmptyName,
}

impl std::fmt::Display for OpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpError::UnknownNode(node) => {
                write!(f, "no schema node is named `{node}`")
            }
            OpError::UnknownField { node, field } => {
                write!(f, "`{node}` has no field `{field}`")
            }
            OpError::NotAProperty { node, field } => {
                write!(f, "`{field}` of `{node}` is positional, not a property")
            }
            OpError::WrongValue { node, field } => {
                write!(f, "`{field}` of `{node}` holds no value that spells in KDL")
            }
            OpError::MisplacedChildren { node } => {
                write!(
                    f,
                    "`{node}` takes its children as nodes, not a `children` value"
                )
            }
            OpError::EmptyName => f.write_str("an op with no node name"),
        }
    }
}

/// Lower one typed op to its KDL node text: arguments by their field
/// bindings' positions, properties by their spellings, children as the
/// nested ops the `children` list holds. The caller indents the result.
pub fn lower_op(
    node: &str,
    fields: &[FieldBinding],
    args: &[(String, OpValue)],
    children: &[String],
) -> Result<String, OpError> {
    if node.is_empty() {
        return Err(OpError::EmptyName);
    }
    let binding_of = |field: &str| fields.iter().find(|binding| binding.field == field);
    let mut positional: Vec<(usize, &OpValue)> = Vec::new();
    let mut properties: Vec<(String, String)> = Vec::new();
    for (field, value) in args {
        let Some(binding) = binding_of(field) else {
            return Err(OpError::UnknownField {
                node: node.to_owned(),
                field: field.clone(),
            });
        };
        let spelled = literal(value).ok_or(OpError::WrongValue {
            node: node.to_owned(),
            field: field.clone(),
        })?;
        match (binding.arg, &binding.property) {
            (Some(at), _) => positional.push((at, value)),
            (None, Some(property)) => properties.push((property.clone(), spelled)),
            (None, None) => {
                return Err(OpError::NotAProperty {
                    node: node.to_owned(),
                    field: field.clone(),
                });
            }
        }
    }
    positional.sort_by_key(|(at, _)| *at);
    let mut words = vec![node.to_owned()];
    for (_, value) in &positional {
        // The value was spelled on the way in; a null spelling cannot
        // happen for the shapes literal() accepts.
        words.push(literal(value).unwrap_or_default());
    }
    let mut text = words.join(" ");
    for (name, value) in properties {
        text.push_str(&format!(" {name}={value}"));
    }
    if children.is_empty() {
        return Ok(text);
    }
    text.push_str(" {\n");
    for child in children {
        text.push_str("        ");
        text.push_str(child);
        text.push('\n');
    }
    text.push_str("    }");
    Ok(text)
}

/// One op value as a KDL literal: strings quoted, booleans prefixed.
fn literal(value: &OpValue) -> Option<String> {
    match value {
        OpValue::Str(text) => Some(quoted(text)),
        OpValue::Int(number) => Some(number.to_string()),
        OpValue::Bool(flag) => Some(if *flag {
            "#true".to_owned()
        } else {
            "#false".to_owned()
        }),
    }
}

/// A KDL v2 string literal with every character escaped that the syntax
/// gives a meaning, ends a line at, or allows nowhere in a document.
pub fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other
                if other.is_control()
                    || matches!(other, '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}' | '\u{feff}') =>
            {
                out.push_str(&format!("\\u{{{:x}}}", u32::from(other)));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}
