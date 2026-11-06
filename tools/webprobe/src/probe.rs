//! `webprobe probe`: a batched, three-valued liveness probe of the
//! grant scopes — alive, stale or gone — from `cgroup.procs` and the
//! liveness flocks, read-only. An unprobable entry is omitted and
//! named in the exit, never read as free.

use clap::Args;
use webprobe_lease::{GrantView, Probed, ProcRoots, Ulid};
use webprobe_report::{Exit, Format, Value, VerdictRecord};

use crate::interrupt::Shared;
use crate::prune;

#[derive(Args)]
pub(crate) struct ProbeArgs {
    /// Probe only this grant; repeatable. Default: every grant
    #[arg(long = "grant", value_name = "ID", value_parser = ulid_of)]
    grants: Vec<Ulid>,
    /// The output encoding
    #[arg(long, value_parser = crate::format_of, default_value = Format::DEFAULT.spelling())]
    format: Format,
}

fn ulid_of(word: &str) -> Result<Ulid, String> {
    word.parse::<Ulid>()
        .map_err(|why| format!("invalid value `{word}`: {why}"))
}

pub(crate) fn probe(args: ProbeArgs, shared: &Shared) -> Exit {
    let emitter = prune::terminal(args.format);
    let mut vetted = answer(&args);
    vetted.verdict = vetted.verdict.with_field("verb", Value::str("probe"));
    prune::finish(emitter, Ok(vetted), shared)
}

/// The three-valued answer for one grant, with what the answer prints.
struct Answered {
    id: String,
    class: &'static str,
    label: String,
    state: State,
}

enum State {
    /// The holder lives and the scope holds processes.
    Alive,
    /// The holder lives, but nothing runs in its scope.
    Stale,
    /// The holder's lock is free: the holder is gone.
    Gone,
}

impl State {
    fn spelling(&self) -> &'static str {
        match self {
            State::Alive => "alive",
            State::Stale => "stale",
            State::Gone => "gone",
        }
    }
}

fn answer(args: &ProbeArgs) -> crate::Vetted {
    let mut errors: Vec<String> = Vec::new();
    let mut answers: Vec<Answered> = Vec::new();
    let roots = ProcRoots::host();
    let mut absent = false;
    match webprobe_lease::open_present() {
        Err(e) => errors.push(e.to_string()),
        Ok(opened) => match opened.ledger {
            None => absent = true,
            Some(ledger) => {
                let survey = ledger.survey();
                for e in survey.errors {
                    errors.push(e.to_string());
                }
                let mut grants: Vec<&GrantView> = survey.grants.iter().collect();
                if !args.grants.is_empty() {
                    for want in &args.grants {
                        if !grants.iter().any(|g| g.record.id == *want) {
                            errors.push(format!(
                                "probe: grant {want} is not in the ledger {}",
                                opened.root.display()
                            ));
                        }
                    }
                    grants.retain(|g| args.grants.contains(&g.record.id));
                }
                grants.sort_by_key(|g| g.record.id);
                for grant in grants {
                    let id = grant.record.id.to_string();
                    let state = match &grant.liveness {
                        Probed::Dead => State::Gone,
                        Probed::Live => match grant.record.cgroup_path.as_deref() {
                            // The holder lives but never attached a
                            // scope: nothing of its browser runs.
                            None => State::Stale,
                            Some(rel) => match webprobe_lease::scope_pids(&roots, rel) {
                                Err(e) => {
                                    errors.push(format!("probe: grant {id}: {e}"));
                                    continue;
                                }
                                Ok(None) => State::Stale,
                                Ok(Some(pids)) if pids.is_empty() => State::Stale,
                                Ok(Some(_)) => State::Alive,
                            },
                        },
                        // Unknown — or a liveness this build does not
                        // know — is never read as gone.
                        other => {
                            errors
                                .push(format!("probe: grant {id}: liveness is unknown: {other:?}"));
                            continue;
                        }
                    };
                    answers.push(Answered {
                        id,
                        class: grant.record.class.spelling(),
                        label: grant.record.label.clone(),
                        state,
                    });
                }
            }
        },
    }

    let mut values = Vec::new();
    let mut lines = Vec::new();
    let mut counts = (0usize, 0usize, 0usize);
    for grant in &answers {
        match grant.state {
            State::Alive => counts.0 += 1,
            State::Stale => counts.1 += 1,
            State::Gone => counts.2 += 1,
        }
        values.push(Value::Map(vec![
            ("id".to_owned(), Value::str(grant.id.clone())),
            ("class".to_owned(), Value::str(grant.class)),
            ("label".to_owned(), Value::str(grant.label.clone())),
            ("state".to_owned(), Value::str(grant.state.spelling())),
        ]));
        lines.push(format!(
            "probe {} {} held by {}",
            grant.id,
            grant.state.spelling(),
            grant.label
        ));
    }
    for e in &errors {
        lines.push(format!("error {e}"));
    }
    let exit = if errors.is_empty() {
        Exit::Pass
    } else {
        Exit::Infra
    };
    let reason = if absent && errors.is_empty() {
        format!(
            "the ledger {} does not exist yet; no grant to probe",
            webprobe_lease::inspect()
                .map(|found| found.root.display().to_string())
                .unwrap_or_default()
        )
    } else if errors.is_empty() {
        format!(
            "{} grants probed: {} alive, {} stale, {} gone",
            answers.len(),
            counts.0,
            counts.1,
            counts.2
        )
    } else {
        format!(
            "{} of {} grants probed; {} could not be: {}",
            answers.len(),
            answers.len() + errors.len(),
            errors.len(),
            errors[0]
        )
    };
    let mut verdict = VerdictRecord::new(exit)
        .with_reason(reason)
        .with_field("probes", Value::List(values));
    for line in lines {
        verdict = verdict.with_line(line);
    }
    crate::Vetted {
        events: Vec::new(),
        verdict,
    }
}
