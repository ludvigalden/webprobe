//! Real lease progress routed through the binary's adapter into the
//! report emitter: the structured payload at every format and level,
//! stream placement, nothing live in json, and a routing failure that
//! is held rather than dropped.

use std::path::Path;

use webprobe::{ProgressRouter, queue_outcome};
use webprobe_lease::{Outcome, Progress};
use webprobe_report::{Emitter, Event, Exit, Format, Level, QueueOutcome, Secrets, VerdictRecord};

use crate::Report;
use crate::queue_cases::{NOW_MS, lease, mint, seed_grant, setup};

const BUDGET: &str = "mem 96% cpu 32% psi-mem 0.35%";

pub(crate) fn run(report: &mut Report, scratch: &Path) {
    report.check(
        "progress-routed-levels",
        routed(&scratch.join("progress-routed")),
    );
    report.check("progress-router-holds-failure", held_failure());
}

/// One queued-then-granted-then-released request, recorded once from
/// the lease crate's own callback.
fn recorded(dir: &Path) -> Result<(Vec<Progress>, String, QueueOutcome), String> {
    let (ledger, probes) = setup(dir, NOW_MS, 0)?;
    let held = seed_grant(&ledger, 9, 3000, 1000, NOW_MS, 100_000)?;
    let id = mint(&ledger, NOW_MS, 1)?;
    let mut events: Vec<Progress> = Vec::new();
    let first = ledger.request(lease(id, "a", 200, 100)?, probes, NOW_MS, &mut |p| {
        events.push(p.clone())
    });
    if queue_outcome(&first).is_some() {
        return Err(format!("the first round settled as {}", first.kind()));
    }
    let Outcome::Queued(ticket) = first else {
        return Err(format!("the first round was {}", first.kind()));
    };
    drop(held);
    let granted = ticket.round(NOW_MS + 1_250, &mut |p| events.push(p.clone()));
    let outcome = queue_outcome(&granted).ok_or("the second round did not settle")?;
    let Outcome::Granted(grant) = granted else {
        return Err(format!("the second round was {}", granted.kind()));
    };
    grant
        .release(&mut |p| events.push(p.clone()))
        .map_err(|e| e.to_string())?;
    Ok((events, id.to_string(), outcome))
}

fn routed(dir: &Path) -> Result<(), String> {
    let (events, id, outcome) = recorded(dir)?;
    if outcome != QueueOutcome::Granted {
        return Err(format!("outcome {}", outcome.spelling()));
    }
    let want_text = [
        format!("queue position 1; budget {BUDGET}"),
        format!("queue granted {id} after 1250 ms"),
        format!("lease granted {id}"),
        format!("lease released {id}"),
    ];
    let want_events = ["position", "granted", "granted", "released"];
    let mut census = Vec::new();
    for format in Format::ALL {
        for level in Level::ALL {
            let (out, err) = emit_all(format, level, &events)?;
            let live = level >= Level::Steps;
            let at = format!("{}/{}", format.spelling(), level.spelling());
            match format {
                Format::Text => {
                    let err_lines: Vec<&str> = err.lines().collect();
                    let want: Vec<&str> = if live {
                        want_text.iter().map(String::as_str).collect()
                    } else {
                        Vec::new()
                    };
                    if err_lines != want {
                        return Err(format!("{at}: stderr {err_lines:?}, want {want:?}"));
                    }
                    if out
                        .lines()
                        .any(|l| l.starts_with("queue ") || l.starts_with("lease "))
                    {
                        return Err(format!("{at}: progress on stdout"));
                    }
                }
                Format::Ndjson => {
                    if !err.is_empty() {
                        return Err(format!("{at}: stderr is not empty"));
                    }
                    let objects: Vec<serde_json::Value> = out
                        .lines()
                        .map(|l| serde_json::from_str(l).map_err(|e| format!("{at}: {e}")))
                        .collect::<Result<_, _>>()?;
                    let progress: Vec<&serde_json::Value> = objects
                        .iter()
                        .filter(|o| o.get("event").is_some())
                        .collect();
                    let names: Vec<&str> = progress
                        .iter()
                        .filter_map(|o| o["event"].as_str())
                        .collect();
                    let want: Vec<&str> = if live {
                        want_events.to_vec()
                    } else {
                        Vec::new()
                    };
                    if names != want {
                        return Err(format!("{at}: events {names:?}, want {want:?}"));
                    }
                    if live {
                        let position = progress[0];
                        if position["type"] != "queue"
                            || position["position"] != 1
                            || position["ahead_of"] != serde_json::json!([])
                            || position["budget"] != BUDGET
                        {
                            return Err(format!("{at}: position {position}"));
                        }
                        if progress[1]["queued_ms"] != 1250 || progress[1]["id"] != id.as_str() {
                            return Err(format!("{at}: queue granted {}", progress[1]));
                        }
                        if progress[3]["type"] != "lease" || progress[3]["id"] != id.as_str() {
                            return Err(format!("{at}: lease released {}", progress[3]));
                        }
                    }
                }
                Format::Json => {
                    let document: serde_json::Value =
                        serde_json::from_str(out.trim()).map_err(|e| format!("{at}: {e}"))?;
                    if document["events"] != serde_json::json!([]) {
                        return Err(format!("{at}: the document carries live events"));
                    }
                    if !err.is_empty() {
                        return Err(format!("{at}: stderr is not empty"));
                    }
                }
                // Agent mode keeps stdout to verdict lines and one
                // summary object; progress is the same stderr chatter
                // the text encoding prints.
                Format::Agent => {
                    let want: Vec<&str> = if live {
                        want_text.iter().map(String::as_str).collect()
                    } else {
                        Vec::new()
                    };
                    let err_lines: Vec<&str> = err.lines().collect();
                    if err_lines != want {
                        return Err(format!("{at}: stderr {err_lines:?}, want {want:?}"));
                    }
                    let document: serde_json::Value = serde_json::from_str(
                        out.lines()
                            .next_back()
                            .ok_or(format!("{at}: stdout is empty"))?,
                    )
                    .map_err(|e| format!("{at}: the last line is not the summary object: {e}"))?;
                    if document["schemaVersion"] != serde_json::json!(1)
                        || document["code"] != serde_json::json!(0)
                        || document["failing"] != serde_json::json!([])
                    {
                        return Err(format!("{at}: summary object {document}"));
                    }
                    if out.lines().count() != 1 {
                        return Err(format!(
                            "{at}: progress-free stdout carries more than the summary object"
                        ));
                    }
                }
                _ => return Err(format!("{at}: a format this case does not know")),
            }
            census.push(at);
        }
    }
    println!(
        "  {} lease events routed at {} combinations",
        events.len(),
        census.len()
    );
    Ok(())
}

/// Every event through one router into one emitter, then a verdict.
fn emit_all(format: Format, level: Level, events: &[Progress]) -> Result<(String, String), String> {
    let mut out = Vec::new();
    let mut err = Vec::new();
    {
        let mut emitter = Emitter::new(format, level, &mut out, &mut err, Secrets::new());
        let mut router = ProgressRouter::new(&mut emitter);
        for event in events {
            router.route(event);
        }
        router.finish().map_err(|e| format!("routing: {e}"))?;
        emitter
            .emit(Event::verdict(
                VerdictRecord::new(Exit::Pass).with_reason("routed"),
            ))
            .map_err(|e| e.to_string())?;
        emitter.finish().map_err(|e| e.to_string())?;
    }
    Ok((
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    ))
}

/// An event the emitter refuses (here: one after the verdict) is held
/// and reported by `finish`, and nothing after it is written.
fn held_failure() -> Result<(), String> {
    let id = webprobe_lease::Ulid::from_parts(NOW_MS, [3; 10]).ok_or("a ulid")?;
    let event = Progress::Lease(webprobe_lease::LeaseEvent::Released { id });
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut emitter = Emitter::new(
        Format::Text,
        Level::Steps,
        &mut out,
        &mut err,
        Secrets::new(),
    );
    emitter
        .emit(Event::verdict(VerdictRecord::new(Exit::Pass)))
        .map_err(|e| e.to_string())?;
    let mut router = ProgressRouter::new(&mut emitter);
    router.route(&event);
    router.route(&event);
    match router.finish() {
        Ok(()) => Err("a refused event was dropped silently".into()),
        Err(_) => {
            drop(emitter);
            if !err.is_empty() {
                return Err("a refused event reached stderr".into());
            }
            Ok(())
        }
    }
}
