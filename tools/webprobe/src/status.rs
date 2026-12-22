//! `webprobe status`: a report-only view of the ledger `run` would use.
//! It reads no stdin, creates nothing and holds no lock; the whole
//! answer rides the verdict, printed before any non-zero exit.

use clap::Args;
use webprobe_lease::{LearnState, Probed, Survey};
use webprobe_report::{Exit, Format, Value, VerdictRecord};

use crate::interrupt::Shared;
use crate::prune;

/// How many valid learn files the text output names; past it, a host that
/// has run many documents would bury the rest.
const LEARN_LISTED: usize = 10;

#[derive(Args)]
pub(crate) struct StatusArgs {
    /// The output encoding
    #[arg(long, value_parser = crate::format_of, default_value = Format::DEFAULT.spelling())]
    format: Format,
}

pub(crate) fn status(args: StatusArgs, shared: &Shared) -> Exit {
    let emitter = prune::terminal(args.format);
    let mut vetted = answer();
    vetted.verdict = vetted.verdict.with_field("verb", Value::str("status"));
    prune::finish(emitter, Ok(vetted), shared)
}

/// One read-only answer: the ledger, its grants and queue, the budget
/// and the learn files, with every unreadable thing named and nothing
/// guessed at.
fn answer() -> crate::Vetted {
    let mut errors: Vec<webprobe_lease::Error> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    let now = webprobe_lease::now_ms().ok();

    let mut ledger_value = Value::Null;
    let mut grants_value = Value::List(Vec::new());
    let mut queue_value = Value::Map(Vec::new());
    let mut learn_value = Value::List(Vec::new());
    // grants, live grants, depth, waiting, dead, learn files, ignored
    let mut counts = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    match webprobe_lease::open_present() {
        Err(e) => errors.push(e),
        Ok(opened) => {
            let source = if std::env::var_os(webprobe_lease::ENV_OVERRIDE).is_some() {
                webprobe_lease::ENV_OVERRIDE
            } else {
                "the default chain"
            };
            match opened.ledger {
                None => {
                    ledger_value = Value::Map(vec![
                        (
                            "root".to_owned(),
                            Value::str(opened.root.display().to_string()),
                        ),
                        ("present".to_owned(), Value::Bool(false)),
                    ]);
                    lines.push(format!(
                        "ledger {} (from {source}) does not exist yet; a leasing verb creates it",
                        opened.root.display()
                    ));
                }
                Some(ledger) => {
                    ledger_value = Value::Map(vec![
                        (
                            "root".to_owned(),
                            Value::str(opened.root.display().to_string()),
                        ),
                        ("present".to_owned(), Value::Bool(true)),
                    ]);
                    lines.push(format!("ledger {} (from {source})", opened.root.display()));
                    let Survey {
                        grants,
                        tickets,
                        learn,
                        errors: more,
                    } = ledger.survey();
                    errors.extend(more);
                    let age = |at: u64| match now {
                        Some(now) => Value::int(now.saturating_sub(at) as i64),
                        None => Value::Null,
                    };
                    let mut grant_values = Vec::new();
                    for grant in &grants {
                        let live = grant.liveness == Probed::Live;
                        counts.0 += 1;
                        counts.1 += usize::from(live);
                        grant_values.push(Value::Map(vec![
                            ("id".to_owned(), Value::str(grant.record.id.to_string())),
                            (
                                "class".to_owned(),
                                Value::str(grant.record.class.spelling()),
                            ),
                            (
                                "reservation_mem_mib".to_owned(),
                                Value::int(grant.record.reservation_mem_mib as i64),
                            ),
                            (
                                "reservation_millicores".to_owned(),
                                Value::int(grant.record.reservation_millicores as i64),
                            ),
                            ("age_ms".to_owned(), age(grant.record.created_at_ms)),
                            ("label".to_owned(), Value::str(grant.record.label.clone())),
                            ("liveness".to_owned(), Value::str(grant.liveness.spelling())),
                        ]));
                        lines.push(format!(
                            "grant {} {} {} MiB {} mc held by {} ({})",
                            grant.record.id,
                            grant.record.class.spelling(),
                            grant.record.reservation_mem_mib,
                            grant.record.reservation_millicores,
                            grant.record.label,
                            grant.liveness.spelling(),
                        ));
                    }
                    grants_value = Value::List(grant_values);
                    let waiting = tickets.len();
                    let dead = tickets
                        .iter()
                        .filter(|t| t.liveness == Probed::Dead)
                        .count();
                    counts.2 = waiting - dead;
                    counts.3 = waiting;
                    counts.4 = dead;
                    queue_value = Value::Map(vec![
                        ("depth".to_owned(), Value::int(counts.2 as i64)),
                        ("waiting".to_owned(), Value::int(waiting as i64)),
                        ("dead".to_owned(), Value::int(dead as i64)),
                    ]);
                    lines.push(format!(
                        "queue depth {} ({} records, {dead} with a dead waiter)",
                        counts.2, waiting
                    ));
                    let mut learn_values = Vec::new();
                    let valid = learn
                        .iter()
                        .filter(|file| matches!(file.state, LearnState::Valid(_)))
                        .count();
                    if valid > LEARN_LISTED {
                        lines.push(format!(
                            "learn: {valid} valid files, listed under `--format json`"
                        ));
                    }
                    counts.5 = learn.len();
                    for file in &learn {
                        let name = file
                            .path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        match &file.state {
                            LearnState::Valid(record) => {
                                learn_values.push(Value::Map(vec![
                                    ("file".to_owned(), Value::str(name.clone())),
                                    ("state".to_owned(), Value::str("valid")),
                                    ("class".to_owned(), Value::str(record.class.spelling())),
                                    ("runs".to_owned(), Value::int(record.runs as i64)),
                                    (
                                        "mem_peak_mib".to_owned(),
                                        Value::int(record.mem_peak_mib as i64),
                                    ),
                                    (
                                        "cpu_millicores".to_owned(),
                                        Value::int(record.cpu_millicores as i64),
                                    ),
                                    (
                                        "updated_at_ms".to_owned(),
                                        Value::int(record.updated_at_ms as i64),
                                    ),
                                ]));
                                if valid <= LEARN_LISTED {
                                    lines.push(format!(
                                        "learn {name} valid: {} runs, {} MiB peak, {} mc",
                                        record.runs, record.mem_peak_mib, record.cpu_millicores
                                    ));
                                }
                            }
                            LearnState::Ignored(why) => {
                                counts.6 += 1;
                                learn_values.push(Value::Map(vec![
                                    ("file".to_owned(), Value::str(name.clone())),
                                    ("state".to_owned(), Value::str("ignored")),
                                    ("code".to_owned(), Value::str(why.code)),
                                    ("why".to_owned(), Value::str(why.why.clone())),
                                ]));
                                lines.push(format!("learn {name} ignored: {}", why.why));
                            }
                        }
                    }
                    learn_value = Value::List(learn_values);
                }
            }
        }
    }

    let budget_value = match webprobe_lease::probe_host(&webprobe_lease::Source::host()) {
        Err(e) => {
            errors.push(e);
            Value::Null
        }
        Ok(probe) => {
            let a = &probe.admission;
            let share = |part: u64, whole: u64| {
                Value::int((u128::from(part) * 10_000 / u128::from(whole.max(1))) as i64)
            };
            lines.push(format!(
                "budget {}% of host memory and {}% of host CPU, {} MiB and {} mc; psi mem {} cpu {}",
                probe.shares.memory_percent,
                probe.shares.cpu_percent,
                a.budget.memory_bytes >> 20,
                a.budget.millicores,
                a.mem_full_avg10,
                probe.reported.cpu_some_avg60,
            ));
            Value::Map(vec![
                (
                    "host".to_owned(),
                    totals(a.host.memory_bytes, a.host.millicores),
                ),
                (
                    "effective".to_owned(),
                    totals(a.effective.memory_bytes, a.effective.millicores),
                ),
                (
                    "budget".to_owned(),
                    totals(a.budget.memory_bytes, a.budget.millicores),
                ),
                (
                    "budget_mem_pct_hundredths".to_owned(),
                    share(a.budget.memory_bytes, a.host.memory_bytes),
                ),
                (
                    "budget_cpu_pct_hundredths".to_owned(),
                    share(a.budget.millicores, a.host.millicores),
                ),
                (
                    "mem_available_bytes".to_owned(),
                    Value::int(a.mem_available_bytes as i64),
                ),
                (
                    "psi_mem_full_avg10".to_owned(),
                    Value::str(a.mem_full_avg10.to_string()),
                ),
                (
                    "psi_cpu_some_avg60".to_owned(),
                    Value::str(probe.reported.cpu_some_avg60.to_string()),
                ),
            ])
        }
    };

    for e in &errors {
        lines.push(format!("error {}: {e}", e.code()));
    }
    let exit = if errors.is_empty() {
        Exit::Pass
    } else {
        Exit::Infra
    };
    let reason = if errors.is_empty() {
        format!(
            "{} grants ({} live), queue depth {}, {} learn files ({} ignored)",
            counts.0, counts.1, counts.2, counts.5, counts.6
        )
    } else {
        format!("{} unreadable input(s): {}", errors.len(), errors[0])
    };
    let mut verdict = VerdictRecord::new(exit)
        .with_reason(reason)
        .with_field("ledger", ledger_value)
        .with_field("grants", grants_value)
        .with_field("queue", queue_value)
        .with_field("learn", learn_value)
        .with_field("budget", budget_value);
    if let Some(first) = errors.first() {
        verdict = verdict.with_field("code", Value::str(first.code()));
    }
    for line in lines {
        verdict = verdict.with_line(line);
    }
    crate::Vetted {
        events: Vec::new(),
        verdict,
    }
}

fn totals(memory_bytes: u64, millicores: u64) -> Value {
    Value::Map(vec![
        ("memory_bytes".to_owned(), Value::int(memory_bytes as i64)),
        ("millicores".to_owned(), Value::int(millicores as i64)),
    ])
}
