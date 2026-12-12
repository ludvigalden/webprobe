//! Session segments: wrapper, typed-op lowering, top-level rules.

/// The nodes a segment's top level may not hold: the probe header
/// is fixed at `init`, and a segment-level `matrix` has no whole-run
/// plan.
pub const FORBIDDEN: [&str; 14] = [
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
    "matrix",
];

/// The nodes a segment's top level may hold directly under the implicit
/// probe: the probe-body vocabulary minus the forbidden headers. A
/// `context` block stands at the probe level, never inside the implicit
/// `page` the bare page-level steps wrap into.
pub const PROBE_LEVEL: [&str; 11] = [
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

/// Wrap one segment's text as the body of the implicit probe the
/// session owns. Every session binding becomes a header `param`, so the
/// scope checker sees the names as bound (use-before-binding and
/// rebinding across commands are its refusals), and a segment of bare
/// page-level steps runs inside the session's default `page`.
pub fn wrap(segment: &str, bindings: &[String], implicit_page: bool) -> String {
    let mut text = String::from("probe \"session\" {\n");
    for name in bindings {
        text.push_str("    param \"");
        text.push_str(name);
        text.push_str("\"\n");
    }
    let body = if implicit_page {
        format!("    page \"main\" {{\n{segment}\n    }}\n")
    } else {
        format!("{segment}\n")
    };
    text.push_str(&body);
    text.push('}');
    text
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

/// A KDL v2 string literal with every character the syntax gives a
/// meaning escaped.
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
            other => out.push(other),
        }
    }
    out.push('"');
    out
}
