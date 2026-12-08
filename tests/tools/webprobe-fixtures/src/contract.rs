//! The contract cases: lists committed beside the fixtures that the
//! build's own tables must still equal. The refusal-code spellings, the
//! exit each runtime code raises and the exit table are part of the
//! schema's compatibility contract (`context.internal/reference/
//! 20_kdlith_integration.md`): within a schema version none is renamed,
//! removed, moved or given another exit, and a new one is appended, to
//! the table and to its list, in the same change.
//!
//! A case names its list as the document (or `doc=`), and `check=`
//! names the table it is compared with: `plan-codes` (the plan's
//! `Code::ALL` spellings), `report-codes` (each runtime code with its
//! exit code and whether a retry may differ) or `exit-codes` (the exit
//! table). `mutate=rename|remove|reorder|insert|truncate` runs the same
//! comparison against the list so changed, and passes only when the
//! comparison finds the change: the check can fail.

use std::fs;
use std::path::Path;

use webprobe_report::{Exit, TABLE};

use crate::manifest::Case;

/// The category whose cases compare committed lists with the build.
pub(crate) const CATEGORY: &str = "contract";

/// Run one contract case.
pub(crate) fn one(suite: &Path, case: &Case) -> Result<String, String> {
    let doc = suite
        .join(&case.category)
        .join(case.option("doc").unwrap_or(&case.id));
    let text = fs::read_to_string(&doc).map_err(|error| format!("{}: {error}", doc.display()))?;
    let committed: Vec<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect();
    let built: Vec<String> = match case.option("check") {
        Some("plan-codes") => webprobe_plan::Code::ALL
            .iter()
            .map(|code| code.spelling().to_owned())
            .collect(),
        Some("report-codes") => webprobe_report::Code::ALL
            .iter()
            .map(|code| {
                format!(
                    "{} {} {}",
                    code.spelling(),
                    exit_number(code.class()),
                    if code.retryable() { "retry" } else { "final" }
                )
            })
            .collect(),
        Some("exit-codes") => TABLE
            .iter()
            .map(|row| format!("{} {}", row.code(), row.name()))
            .collect(),
        Some(other) => return Err(format!("check={other} names no table")),
        None => return Err("a contract case needs check=<table>".to_owned()),
    };
    match case.option("mutate") {
        None => {
            let found = compare(&committed, &built);
            if found.is_empty() {
                Ok(format!("  {} entries", built.len()))
            } else {
                Err(found.join("; "))
            }
        }
        Some(how) => {
            let changed = mutate(committed, how)?;
            if compare(&changed, &built).is_empty() {
                Err(format!("the comparison did not find a {how} change"))
            } else {
                Ok(format!("  a {how} change is found"))
            }
        }
    }
}

/// The process exit code of an exit class.
fn exit_number(class: Exit) -> u8 {
    TABLE
        .iter()
        .find(|row| row.exit() == class)
        .map_or(u8::MAX, |row| row.code())
}

/// What differs between the committed list and the build's table: an
/// entry that changed or moved, an entry the build no longer has, and
/// an entry not yet recorded (a new one is appended to both).
fn compare(committed: &[String], built: &[String]) -> Vec<String> {
    let mut found = Vec::new();
    for (at, (want, have)) in committed.iter().zip(built).enumerate() {
        if want != have {
            found.push(format!(
                "entry {}: the list holds `{want}`, the build has `{have}`",
                at + 1
            ));
        }
    }
    if committed.len() > built.len() {
        found.push(format!(
            "the list holds {} entries the build no longer has, from `{}`",
            committed.len() - built.len(),
            committed[built.len()]
        ));
    }
    if built.len() > committed.len() {
        found.push(format!(
            "{} entries are not in the list, from `{}`: append them",
            built.len() - committed.len(),
            built[committed.len()]
        ));
    }
    found.truncate(5);
    found
}

/// The list changed the way a careless edit would change the table.
fn mutate(mut list: Vec<String>, how: &str) -> Result<Vec<String>, String> {
    if list.len() < 3 {
        return Err("a mutation needs a list of at least three entries".to_owned());
    }
    match how {
        "rename" => {
            let middle = list.len() / 2;
            list[middle].insert(0, 'x');
        }
        "remove" => {
            list.remove(1);
        }
        "reorder" => list.swap(0, 1),
        "insert" => list.insert(1, "added-entry".to_owned()),
        "truncate" => {
            list.pop();
        }
        other => return Err(format!("mutate={other} is not a known change")),
    }
    Ok(list)
}
