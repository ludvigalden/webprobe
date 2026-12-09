//! Lease state around `run` cases: a peer grant that holds the budget
//! so the run must queue, and the checks every `run` case ends with.
//! Everything happens in the case's own scratch ledger.

use std::fs;
use std::path::{Path, PathBuf};

use webprobe_lease::{
    Candidates, Class, Grant, LeaseRequest, Ledger, Outcome, Probes, Request, Source, StatfsProbe,
    locate_with,
};

use crate::manifest::Case;

/// Memory the blocker leaves free: below every class default, so no
/// run can be admitted beside it.
const BLOCKER_SLACK_MIB: u64 = 32;
/// How long the blocker may wait for its own grant: admission reads the
/// host's real pressure, which sibling batches raise for a while. A
/// blocker that is not granted fails the case, never passes it.
const BLOCKER_WAIT_MS: u64 = 120_000;

/// A grant held by the harness for the length of one run.
pub(crate) struct Blocker {
    // Dropped before the ledger it borrows.
    grant: Option<Grant<'static>>,
}

impl Drop for Blocker {
    fn drop(&mut self) {
        if let Some(grant) = self.grant.take() {
            // A failed release leaves a record the run's checks report.
            let _ = grant.release(&mut |_| {});
        }
    }
}

/// Hold a grant reserving the budget less [`BLOCKER_SLACK_MIB`] in the
/// ledger at `root`, when the case asks for one.
pub(crate) fn blocker(case: &Case, root: &Path, scratch: &Path) -> Result<Option<Blocker>, String> {
    match case.option("blocker") {
        None => return Ok(None),
        Some("yes") => {}
        Some(other) => return Err(format!("blocker={other} is not yes")),
    }
    let root = root.to_str().ok_or("the ledger path is not UTF-8")?;
    let located = locate_with(&Candidates::with_override(root), &StatfsProbe)
        .map_err(|e| format!("blocker: {e}"))?;
    // One small leak per blocker case keeps the grant's borrow simple.
    let ledger: &'static Ledger = Box::leak(Box::new(located));
    let source = Source::host();
    let budget = ledger
        .fence_probed("fixture-budget", &source, |_, probe| {
            Ok(probe.admission.budget)
        })
        .map_err(|e| format!("blocker: {e}"))?;
    let parent = ledger
        .parent_slice(&source)
        .map_err(|e| format!("blocker: {e}"))?;
    let mib = (budget.memory_bytes >> 20).saturating_sub(BLOCKER_SLACK_MIB);
    let request = Request::new(mib, Class::Full.default_millicores())
        .ok_or("blocker: the reservation is not representable")?;
    let id = ledger.mint().map_err(|e| format!("blocker: {e}"))?;
    let artifact = scratch.join("blocker");
    let request = LeaseRequest::new(
        id,
        Class::Full,
        request,
        "fixture-blocker",
        artifact.to_string_lossy(),
    )
    .with_wait_timeout_ms(BLOCKER_WAIT_MS);
    let now = webprobe_lease::now_ms().map_err(|e| format!("blocker: {e}"))?;
    let outcome = ledger.request(
        request,
        Probes::new(source, parent.cpu_stat()),
        now,
        &mut |_| {},
    );
    let outcome = match outcome {
        Outcome::Queued(ticket) => ticket.wait(&mut |_| {}),
        other => other,
    };
    match outcome {
        Outcome::Granted(grant) => Ok(Some(Blocker { grant: Some(grant) })),
        Outcome::Refused(refused) => Err(format!("blocker refused: {refused}")),
        Outcome::Timeout(timed) => {
            Err(format!("blocker not granted within {} ms", timed.waited_ms))
        }
        Outcome::Queued(_) => Err("blocker still queued".to_owned()),
    }
}

/// After a `run` or `session` case (`verb=run`, `verb=session`): the
/// ledger holds no record, the run's grant lock exists exactly when it
/// was granted, nothing revoked it, its scope is gone, and `run.json`
/// carries the lease keys.
pub(crate) fn check(case: &Case, state: &Path, ledger: &Path, problems: &mut Vec<String>) {
    if !matches!(case.option("verb"), Some("run" | "session")) {
        return;
    }
    for dir in ["grants", "tickets"] {
        let records = fs::read_dir(ledger.join(dir))
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .filter(|name| name.ends_with(".json"))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if !records.is_empty() {
            problems.push(format!("ledger {dir}/ still holds {}", records.join(", ")));
        }
    }
    // A run interrupted or timed out while queued leaves its ticket's
    // lock file: lock files are never unlinked.
    if case.option("ticket-lock") == Some("yes") {
        let locks = fs::read_dir(ledger.join("tickets"))
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|entry| entry.file_name().to_string_lossy().ends_with(".lock"))
                    .count()
            })
            .unwrap_or(0);
        if locks == 0 {
            problems.push("ledger tickets/ kept no lock file".to_owned());
        }
    }
    let granted = match case.option("granted") {
        Some("yes") => true,
        Some("no") => false,
        other => {
            problems.push(format!("granted={other:?} is not yes or no"));
            return;
        }
    };
    let runs = state.join("webprobe").join("runs");
    let Ok(entries) = fs::read_dir(&runs) else {
        return;
    };
    for dir in entries.filter_map(Result::ok).map(|entry| entry.path()) {
        run_lease(case, &dir, ledger, granted, problems);
    }
}

fn run_lease(case: &Case, dir: &Path, ledger: &Path, granted: bool, problems: &mut Vec<String>) {
    let id = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lock = ledger.join("grants").join(format!("{id}.lock"));
    if lock.exists() != granted {
        problems.push(format!(
            "grant lock {id}.lock present={} (granted={granted})",
            lock.exists()
        ));
    }
    if ledger.join("grants").join(format!("{id}.revoked")).exists() {
        problems.push(format!("grant {id} was revoked"));
    }
    let Ok(bytes) = fs::read(dir.join("run.json")) else {
        return;
    };
    let Ok(record) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        problems.push("run.json is not JSON".to_owned());
        return;
    };
    let grant = record.get("grant");
    match grant {
        Some(serde_json::Value::Null) if !granted => {}
        Some(grant) if granted => {
            if grant.get("id").and_then(serde_json::Value::as_str) != Some(id.as_str()) {
                problems.push(format!("run.json grant.id is not {id}"));
            }
            match grant.get("cgroup_path").and_then(serde_json::Value::as_str) {
                Some(rel) => {
                    let scope = PathBuf::from(format!("/sys/fs/cgroup{rel}"));
                    if !rel.ends_with(&format!("/{id}.scope")) {
                        problems.push(format!("run.json names scope {rel}, not {id}.scope"));
                    } else if scope.exists() {
                        problems.push(format!("scope {} outlived the run", scope.display()));
                    }
                }
                None => problems.push("run.json grant has no cgroup_path".to_owned()),
            }
        }
        other => problems.push(format!("run.json grant {other:?} (granted={granted})")),
    }
    let queued = record.get("queued_ms").and_then(serde_json::Value::as_u64);
    match (queued, case.option("queued-min")) {
        (None, _) => problems.push("run.json queued_ms is not an integer".to_owned()),
        (Some(ms), Some(min)) if min.parse::<u64>().is_ok_and(|min| ms < min) => {
            problems.push(format!("run.json queued_ms {ms} is below {min}"));
        }
        _ => {}
    }
    let outcome = record
        .get("queue_outcome")
        .map(|v| v.as_str().unwrap_or("none").to_owned());
    let want = case.option("outcome").unwrap_or("none");
    if outcome.as_deref() != Some(want) {
        problems.push(format!(
            "run.json queue_outcome {outcome:?} (expected {want})"
        ));
    }
    for key in ["class", "class_source", "exit_code"] {
        if record.get(key).is_none() {
            problems.push(format!("run.json lacks {key}"));
        }
    }
    match record.get("peaks").and_then(|p| p.get("memory_bytes")) {
        None => problems.push("run.json lacks peaks.memory_bytes".to_owned()),
        Some(peak) if peak.is_u64() != granted => {
            problems.push(format!(
                "run.json peaks.memory_bytes {peak} (granted={granted})"
            ));
        }
        Some(_) => {}
    }
    let artifact = record
        .get("artifact_path")
        .and_then(serde_json::Value::as_str);
    if artifact != dir.to_str() {
        problems.push(format!(
            "run.json artifact_path {artifact:?} is not the run dir"
        ));
    }
}
