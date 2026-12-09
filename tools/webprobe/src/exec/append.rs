//! Accumulation across loop iterations: `list … append-to=NAME`.
//!
//! A loop that holds such a read opens its accumulation before its
//! first iteration, as an empty list in the frame around the loop, so
//! the name outlives the loop frame the iterations clear and a read of
//! it before the first page is an empty list. Each iteration's read
//! appends its rows, bounded by `append-limit=`; the loop that stands
//! directly in the accumulation's frame closes it, once, with the one
//! record the whole binding gets: a `list` capture of everything
//! appended, settled like any capture (saved or inline, redacted,
//! ceilings enforced), and the elision, if any, declared.

use std::collections::BTreeMap;

use webprobe_plan::{Append, Step};
use webprobe_report::{Limitation, SecretSource, Status, Step as Record};

use super::capture::Form;
use super::{Appending, Flow, Info, Interp, Row, Val, children_of, elapsed_ms};
use crate::Failure;

/// Every accumulation the steps hold, outermost reads first: the
/// reads' names with their bound, secrecy and `save=`. An `include`
/// is a scope of its own, opened by the loops inside it.
fn found(
    steps: &[Step],
    out: &mut BTreeMap<String, (Append, bool, Option<bool>, webprobe_plan::Site)>,
) {
    for step in steps {
        match step {
            Step::ListRead {
                append: Some(append),
                secret,
                save,
                site,
                ..
            } => {
                out.entry(append.to.clone())
                    .or_insert_with(|| (append.clone(), *secret, *save, site.clone()));
            }
            Step::Include { .. } => {}
            Step::If {
                then, otherwise, ..
            } => {
                found(then, out);
                found(otherwise, out);
            }
            other => {
                if let Some(children) = children_of(other) {
                    found(children, out);
                }
            }
        }
    }
}

impl Interp<'_, '_> {
    /// Open the accumulations a loop's body holds that no enclosing
    /// scope has opened yet. Returns the names of every accumulation the
    /// body appends to.
    pub(super) fn open_appends(&mut self, children: &[Step]) -> Vec<String> {
        let mut names = BTreeMap::new();
        found(children, &mut names);
        let depth = self.scopes.len();
        for (name, (append, secret, save, site)) in &names {
            if self.lookup(name).is_some() && self.appends.contains_key(name) {
                continue;
            }
            self.appends.insert(
                name.clone(),
                Appending {
                    limit: append.limit,
                    elide: append.elide,
                    elided: 0,
                    order: None,
                    secret: *secret,
                    save: *save,
                    site: site.clone(),
                    depth,
                },
            );
            if let Some(frame) = self.scopes.last_mut() {
                frame.insert(name.clone(), Val::List(Vec::new()));
            }
            if *secret {
                self.secret_names.insert(name.clone());
            }
        }
        names.into_keys().collect()
    }

    /// Add one page's rows to the accumulation: past the bound the step
    /// fails (`fail`) or the rows are dropped and counted (`elide`).
    /// The error is the step's message.
    pub(super) fn append_page(&mut self, append: &Append, rows: &[Row]) -> Result<(), String> {
        let name = &append.to;
        let Some(state) = self.appends.get_mut(name) else {
            return Err(format!("`{name}` has no open accumulation"));
        };
        let held = match self
            .scopes
            .iter_mut()
            .rev()
            .find_map(|frame| frame.get_mut(name))
        {
            Some(Val::List(held)) => held,
            _ => return Err(format!("`{name}` holds no accumulated list")),
        };
        let room = usize::try_from(state.limit).unwrap_or(usize::MAX);
        let room = room.saturating_sub(held.len());
        let take = if rows.len() > room {
            if !state.elide {
                // A secret read names the bound and never the counts.
                return Err(if state.secret {
                    format!(
                        "the rows of `{name}` would pass `append-limit={}`",
                        state.limit
                    )
                } else {
                    format!(
                        "the rows of `{name}` would pass `append-limit={}`: {} held, {} more on \
                         this page",
                        state.limit,
                        held.len(),
                        rows.len()
                    )
                });
            }
            state.elided += u64::try_from(rows.len() - room).unwrap_or(u64::MAX);
            room
        } else {
            rows.len()
        };
        for row in rows.iter().take(take) {
            held.push(normalized(row, &mut state.order));
        }
        if state.secret {
            let page = Val::List(rows.to_vec()).render();
            self.vault.bind(name, SecretSource::Capture, &page);
        }
        Ok(())
    }

    /// Close the accumulations a loop's body appends to: for every one
    /// whose frame is the frame the loop stands in, the loop is the
    /// outermost user, and the whole binding is recorded now.
    pub(super) fn close_appends(&mut self, names: &[String]) -> Result<(), Failure> {
        let depth = self.scopes.len();
        for name in names {
            let Some(state) = self.appends.get(name).cloned() else {
                continue;
            };
            if state.depth != depth {
                continue;
            }
            let Some(Val::List(rows)) = self.lookup(name).cloned() else {
                continue;
            };
            let total = rows.len();
            let value = Val::List(rows);
            let started = std::time::Instant::now();
            let info = Info {
                site: state.site.clone(),
                name: "list".to_owned(),
                label: None,
                optional: false,
                timeout_ms: None,
                capture: Some(name.clone()),
                secret: state.secret,
                show: webprobe_kdl::types::Show::None,
            };
            let mut detail = self.detail(&info);
            detail.observed = Some(value.render());
            if state.secret {
                self.vault
                    .bind(name, SecretSource::Capture, &value.render());
            }
            self.settle_capture(&info, &mut detail, name, &Form::List, &value, state.save)?;
            detail.duration_ms = Some(elapsed_ms(started));
            let line = state.site.line;
            self.flow_note(format!(
                "append {name}: {total} rows (limit {}, elided {}, line {line})",
                state.limit, state.elided
            ));
            if state.elided > 0 {
                self.declare_limit(Limitation::AppendTruncated {
                    items: state.elided,
                });
            }
            self.record(Record::new(Status::Ok, None).with_detail(detail));
            // What was declared is declared once: a later loop that
            // appends on counts only the rows it drops itself.
            if let Some(state) = self.appends.get_mut(name) {
                state.elided = 0;
            }
        }
        Ok(())
    }

    /// A loop ended: its accumulations are recorded when it ran to its
    /// end, and forgotten when it was aborted.
    pub(super) fn settle_appends(&mut self, names: &[String], flow: &Flow) -> Result<(), Failure> {
        if matches!(flow, Flow::Next) {
            self.close_appends(names)
        } else {
            self.drop_appends(names);
            Ok(())
        }
    }

    /// Forget the accumulations of a loop that ended in an error or an
    /// abort: no record claims a partial binding, and the partial list
    /// leaves the frame it was opened in.
    pub(super) fn drop_appends(&mut self, names: &[String]) {
        let depth = self.scopes.len();
        for name in names {
            if self
                .appends
                .get(name)
                .is_some_and(|state| state.depth == depth)
            {
                self.appends.remove(name);
                if let Some(frame) = self.scopes.last_mut() {
                    frame.remove(name);
                }
            }
        }
    }
}

/// A row in the accumulation's field order, which the first row set.
fn normalized(row: &Row, order: &mut Option<Vec<String>>) -> Row {
    let Row::Record(fields) = row else {
        return row.clone();
    };
    let names = order.get_or_insert_with(|| fields.iter().map(|(name, _)| name.clone()).collect());
    let mut sorted = Vec::with_capacity(fields.len());
    for name in names.iter() {
        if let Some(field) = fields.iter().find(|(field, _)| field == name) {
            sorted.push(field.clone());
        }
    }
    Row::Record(sorted)
}
