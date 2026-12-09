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
//! exit code and whether a retry may differ), `exit-codes` (the exit
//! table) or `fragment-copy` (the `fragment next-page` the extraction
//! profile ships, which the run fixtures keep a copy of: the doc is that
//! copy and its fragment body must equal the shipped one, line for
//! line). `mutate=rename|remove|reorder|insert|truncate` runs the same
//! comparison against the list so changed, and passes only when the
//! comparison finds the change: the check can fail.

use std::fs;
use std::path::Path;

use webprobe_report::{Exit, TABLE};

use crate::manifest::Case;

/// The category whose cases compare committed lists with the build.
pub(crate) const CATEGORY: &str = "contract";

/// Run one contract case.
pub(crate) fn one(suite: &Path, schema: &Path, case: &Case) -> Result<String, String> {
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
        Some("fragment-copy") => {
            // The repository root is the schema directory's parent: the
            // suite itself runs from a scratch copy.
            let root = schema
                .parent()
                .ok_or("the schema directory has no parent")?;
            let shipped =
                root.join("context/profiles/extraction/packages/scraping/link_follow_patterns.kdl");
            let shipped = fs::read_to_string(&shipped)
                .map_err(|error| format!("{}: {error}", shipped.display()))?;
            let body = fragment_body(&shipped, "next-page")
                .ok_or("the shipped patterns hold no `fragment next-page`")?;
            // The copy is compared whole: only its fragment, as the
            // shipped file's comment is the shipped file's own.
            let copy = fragment_body(&text, "next-page")
                .ok_or("the copy holds no `fragment next-page`")?;
            return if copy == body {
                Ok(format!("  {} lines", body.len()))
            } else {
                Err("the run fixtures' next-page copy differs from the shipped fragment".to_owned())
            };
        }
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

/// The trimmed lines of the top-level `fragment NAME { ... }` block.
fn fragment_body(text: &str, name: &str) -> Option<Vec<String>> {
    let head = format!("fragment {name} {{");
    let mut lines = text.lines();
    lines.find(|line| line.trim_end() == head)?;
    let mut body = vec![head];
    for line in lines {
        body.push(line.trim_end().to_owned());
        if line == "}" {
            return Some(body);
        }
    }
    None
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
