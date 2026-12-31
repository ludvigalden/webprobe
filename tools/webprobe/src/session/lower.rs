//! Lowering for the session: the schema's node field bindings
//! parsed out of the text the binary carries, one typed op lowered
//! to the KDL node those bindings spell, and the top-level scan.

use std::collections::BTreeMap;

use kdlith_parse::{Event as Parse, Parser, Value as KdlValue};
use serde_json::Value;
use webprobe_plan::{FieldBinding, OpError, OpValue};

/// One parsed schema file's node declarations: node name to its field
/// bindings. The `import` declaration is skipped: it is not an op.
pub(super) struct OpTable(BTreeMap<String, Vec<FieldBinding>>);

impl OpTable {
    /// The field bindings of one node, when the schema declares it.
    pub(super) fn fields(&self, node: &str) -> Option<&[FieldBinding]> {
        self.0.get(node).map(Vec::as_slice)
    }
}

/// Parse every schema document the binary carries into one op table.
/// A schema that parses to nothing here is a broken build, said by the
/// empty table refusing every op.
pub(super) fn table() -> OpTable {
    let mut nodes: BTreeMap<String, Vec<FieldBinding>> = BTreeMap::new();
    for (_, text) in webprobe_vet::schema::SCHEMA {
        read_schema(text, &mut nodes);
    }
    OpTable(nodes)
}

/// One schema document's `node <name> { field … }` declarations:
/// a `field` header one level inside a node declaration binds.
/// One element's header, complete at its children block or its end.
type Header = (String, Vec<String>, Vec<(String, String)>);

fn read_schema(text: &str, nodes: &mut BTreeMap<String, Vec<FieldBinding>>) {
    let mut parser = Parser::new(text);
    // The open elements, outermost first: every Node pushes and every
    // End pops, so a field's parent is the element beneath it.
    let mut stack: Vec<String> = Vec::new();
    // The header being read: the element's name, its positional
    // arguments and its properties, complete at Children or End.
    let mut pending: Option<Header> = None;
    // The node whose block is open, and the stack depth its children
    // sit at.
    let mut declared: Option<(String, usize)> = None;
    while let Ok(Some(event)) = parser.next_event() {
        let is_end = matches!(event.item, Parse::End);
        match event.item {
            Parse::Node { name, .. } => {
                stack.push(name.to_string());
                pending = Some((name.to_string(), Vec::new(), Vec::new()));
            }
            Parse::Entry(entry) => {
                let value = match &entry.value {
                    KdlValue::String(text) => text.to_string(),
                    KdlValue::Number(number) => number.text().to_owned(),
                    KdlValue::Bool(flag) => flag.to_string(),
                    KdlValue::Null => String::new(),
                    _ => String::new(),
                };
                if let Some((_, args, props)) = pending.as_mut() {
                    match entry.name.as_deref() {
                        Some(name) => props.push((name.to_owned(), value)),
                        None => args.push(value),
                    }
                }
            }
            Parse::Children | Parse::End => {
                let completes = pending.take();
                if let Some((name, args, props)) = completes {
                    if name == "node"
                        && let Some(node) = args.first()
                    {
                        declared = Some((node.clone(), stack.len()));
                    }
                    if name == "field"
                        && let Some((node, at)) = &declared
                        && stack.len() == at + 1
                        && let Some(field) = args.first()
                    {
                        let arg = props
                            .iter()
                            .find(|(name, _)| name == "arg")
                            .and_then(|(_, value)| value.parse::<usize>().ok());
                        let property = props
                            .iter()
                            .find(|(name, _)| name == "property")
                            .map(|(_, value)| value.clone());
                        nodes.entry(node.clone()).or_default().push(FieldBinding {
                            field: field.clone(),
                            arg,
                            property,
                        });
                    }
                }
                if is_end {
                    if let Some((_, at)) = &declared
                        && stack.len() <= *at
                    {
                        declared = None;
                    }
                    stack.pop();
                }
            }
            _ => {}
        }
    }
}

/// Whether a segment is a whole document by itself. One that closes a block
/// it did not open would close the wrapper's, and what follows would stand
/// outside of it: a probe header no check of the segment's own nodes sees.
pub(super) fn is_whole(text: &str) -> bool {
    let mut parser = Parser::new(text);
    let mut depth = 0_usize;
    loop {
        match parser.next_event() {
            Ok(Some(event)) => match event.item {
                Parse::Node { .. } => depth += 1,
                Parse::End if depth == 0 => return false,
                Parse::End => depth -= 1,
                _ => {}
            },
            Ok(None) => return depth == 0,
            Err(_) => return false,
        }
    }
}

/// The top-level node names of a segment, for the wrapper's shape.
pub(super) fn top_level(text: &str) -> Result<Vec<String>, String> {
    let mut parser = Parser::new(text);
    let mut names = Vec::new();
    let mut depth = 0_usize;
    while let Ok(Some(event)) = parser.next_event() {
        match event.item {
            Parse::Node { name, .. } => {
                if depth == 0 {
                    names.push(name.to_string());
                }
                depth += 1;
            }
            Parse::Children => {}
            Parse::End => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(names)
}

/// Lower one typed op to its KDL node text, recursively for children.
/// Args map field names to values; a `children` array lowers as nested
/// ops inside the node's braces.
pub(super) fn op(
    table: &OpTable,
    node: &str,
    args: &[(String, Value)],
    children: &[Value],
) -> Result<String, OpError> {
    let Some(fields) = table.fields(node) else {
        return Err(OpError::UnknownNode(node.to_owned()));
    };
    let mut lowered: Vec<(String, OpValue)> = Vec::new();
    for (name, value) in args {
        let value = match value {
            Value::String(text) => OpValue::Str(text.clone()),
            Value::Number(number) => {
                number
                    .as_i64()
                    .map(OpValue::Int)
                    .ok_or(OpError::WrongValue {
                        node: node.to_owned(),
                        field: name.clone(),
                    })?
            }
            Value::Bool(flag) => OpValue::Bool(*flag),
            _ => {
                return Err(OpError::WrongValue {
                    node: node.to_owned(),
                    field: name.clone(),
                });
            }
        };
        lowered.push((name.clone(), value));
    }
    let mut nested = Vec::new();
    for child in children {
        let object = child.as_object().ok_or(OpError::WrongValue {
            node: node.to_owned(),
            field: "children".to_owned(),
        })?;
        let name = object
            .get("op")
            .and_then(Value::as_str)
            .ok_or(OpError::EmptyName)?;
        let child_args: Vec<(String, Value)> = object
            .get("args")
            .and_then(Value::as_object)
            .map(|map| map.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        let child_children = object
            .get("children")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let lowered_child = op(table, name, &child_args, &child_children)?;
        nested.push(lowered_child);
    }
    webprobe_plan::lower_op(node, fields, &lowered, &nested)
}
