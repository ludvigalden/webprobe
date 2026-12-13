//! The nested-loop ceiling: the worst-case iteration count along every
//! nesting path, with each `include` walked at its site so a loop in a
//! fragment multiplies by the loops around every place it is included.

use webprobe_kdl::Item;

use super::{LowerError, Lowering};
use crate::policy::{INCLUDE_MAX_DEPTH, LOOP_ITERATIONS_MAX};
use crate::refusal::Code;
use crate::tree::{At, Scalar};

/// Refuse every nesting path whose product of loop bounds passes the
/// ceiling, at the loop where it first does, and return the worst case
/// over all paths: 1 for a document without loops.
pub(super) fn check(lowering: &mut Lowering<'_, '_>) -> Result<u64, LowerError> {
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
    let mut walk = Walk {
        path: Vec::new(),
        stack: Vec::new(),
        worst: 1,
    };
    for start in starts {
        walk.stack.clear();
        if lowering.forest.node(start).name == "fragment" {
            walk.stack.push(start);
        }
        walk.node(lowering, start, 1)?;
    }
    Ok(walk.worst)
}

struct Walk {
    /// The loops and includes from the top to the node being walked.
    path: Vec<String>,
    /// The fragments being walked, to stop at a cycle or the depth
    /// bound, both of which are refused on their own.
    stack: Vec<At>,
    worst: u64,
}

impl Walk {
    fn node(
        &mut self,
        lowering: &mut Lowering<'_, '_>,
        at: At,
        outer: u64,
    ) -> Result<(), LowerError> {
        let node = lowering.forest.node(at);
        let site = &node.site;
        let place = format!("{}:{}", site.path, site.line);
        // A bound the schema requires but the tree lacks multiplies to
        // the most, so a broken reading is refused, never under-counted.
        let bound = |scalar: Option<&Scalar>| scalar.and_then(Scalar::number).unwrap_or(u64::MAX);
        let factor = match node.name.as_str() {
            "each" => {
                let limit = bound(node.prop("limit"));
                Some((limit, format!("`each limit={limit}` ({place})")))
            }
            "repeat" => {
                let times = bound(node.arg(0));
                Some((times, format!("`repeat {times}` ({place})")))
            }
            "retry-until" => {
                let max = bound(node.prop("max"));
                Some((max, format!("`retry-until max={max}` ({place})")))
            }
            "matrix" => {
                let cells = node
                    .children
                    .iter()
                    .map(|child| &lowering.forest.docs[at.doc].nodes[*child])
                    .filter(|child| child.name == "axis")
                    .fold(1u64, |cells, axis| {
                        // An axis with `from=` takes its values from a host
                        // read: its size is not known here, and vet counts
                        // the cells it reads against the same ceiling.
                        if axis.prop("from").is_some() {
                            return cells;
                        }
                        cells.saturating_mul(axis.args.len().saturating_sub(1) as u64)
                    });
                Some((cells, format!("`matrix` of {cells} cells ({place})")))
            }
            _ => None,
        };
        let mut product = outer;
        let pushed = factor.is_some();
        if let Some((factor, segment)) = factor {
            product = outer.saturating_mul(factor);
            self.path.push(segment);
            self.worst = self.worst.max(product);
            if product > LOOP_ITERATIONS_MAX && outer <= LOOP_ITERATIONS_MAX {
                let count = if product == u64::MAX {
                    format!("more than {}", u64::MAX - 1)
                } else {
                    product.to_string()
                };
                let path = self.path.join(" > ");
                lowering.refuse(
                    Code::LoopCeilingExceeded,
                    at,
                    format!(
                        "nested loops reach a worst case of {count} iterations along {path}, \
                         above the fixed ceiling of {LOOP_ITERATIONS_MAX}"
                    ),
                );
            }
        }
        if let Some(Item::Include(include)) = lowering.forest.node(at).item {
            let fragment = lowering.fragment_of(&include.fragment)?;
            if !self.stack.contains(&fragment) && self.stack.len() < INCLUDE_MAX_DEPTH {
                let place = format!("`include {}` ({place})", include.fragment.written());
                self.path.push(place);
                self.stack.push(fragment);
                for child in lowering.forest.node(fragment).children.clone() {
                    self.node(
                        lowering,
                        At {
                            doc: fragment.doc,
                            node: child,
                        },
                        product,
                    )?;
                }
                self.stack.pop();
                self.path.pop();
            }
        }
        for child in lowering.forest.node(at).children.clone() {
            self.node(
                lowering,
                At {
                    doc: at.doc,
                    node: child,
                },
                product,
            )?;
        }
        if pushed {
            self.path.pop();
        }
        Ok(())
    }
}
