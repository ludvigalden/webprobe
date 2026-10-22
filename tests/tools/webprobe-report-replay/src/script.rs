//! The outcome script: one step or run-level condition per line.

use webprobe_report::{Check, Code, Condition, Run, Status, Step};

/// The check kinds as scripts spell them.
const CHECKS: [(&str, Check); 8] = [
    ("expect", Check::Expect),
    ("expect-fields-row", Check::ExpectFieldsRow),
    ("expect-focused", Check::ExpectFocused),
    ("expect-ordered", Check::ExpectOrdered),
    ("expect-same-set", Check::ExpectSameSet),
    ("repeat-until", Check::RepeatUntil),
    ("each-overflow", Check::EachOverflow),
    ("fail-guard", Check::FailGuard),
];

/// Build a run from the script; an error names the 1-based line.
pub(crate) fn parse(text: &str) -> Result<Run, String> {
    let mut run = Run::new();
    let mut lines = 0;
    for (index, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        lines += 1;
        let fields: Vec<&str> = line.split_whitespace().collect();
        entry(&mut run, &fields).map_err(|why| format!("{}: {why}", index + 1))?;
    }
    if lines == 0 {
        return Err("0: the script names no step or condition".to_owned());
    }
    Ok(run)
}

fn entry(run: &mut Run, fields: &[&str]) -> Result<(), String> {
    match fields {
        ["step", status, check, rest @ ..] => {
            let mut step = Step::new(status_of(status)?, check_of(check)?);
            match rest {
                [] => {}
                [code] => step = step.with_code(code_of(code)?),
                _ => return Err("a step takes at most one code".to_owned()),
            }
            run.push(step);
        }
        ["usage"] => run.raise(Condition::Usage),
        ["refused"] => run.raise(Condition::Refused),
        ["infra", code] => run.raise(Condition::Infra(code_of(code)?)),
        ["interrupted", code] => run.raise(Condition::Interrupted(code_of(code)?)),
        ["leak", hits] => run.leak_hits(
            hits.parse()
                .map_err(|_| format!("leak hits {hits:?} is not a number"))?,
        ),
        _ => return Err(format!("unrecognised line `{}`", fields.join(" "))),
    }
    Ok(())
}

fn status_of(word: &str) -> Result<Status, String> {
    Status::ALL
        .into_iter()
        .find(|status| status.spelling() == word)
        .ok_or_else(|| format!("unknown status {word:?}"))
}

fn check_of(word: &str) -> Result<Option<Check>, String> {
    if word == "-" {
        return Ok(None);
    }
    CHECKS
        .iter()
        .find(|(name, _)| *name == word)
        .map(|(_, check)| Some(*check))
        .ok_or_else(|| format!("unknown check {word:?}"))
}

fn code_of(word: &str) -> Result<Code, String> {
    Code::ALL
        .iter()
        .copied()
        .find(|code| code.spelling() == word)
        .ok_or_else(|| format!("unknown code {word:?}"))
}
