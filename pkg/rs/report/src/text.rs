//! The text encoder: one line per event, with the stream placement
//! the design fixes — queue, lease and refusal lines on stderr, the
//! rest on stdout.

use std::io::{self, Write};

use crate::event::{Event, NoteKind, Refusal, VerdictRecord, shown_value};
use crate::outcome::Status;
use crate::record::Show;

/// Write one event at text width. Queue, lease and refusal lines go to
/// stderr; everything else goes to stdout.
pub(crate) fn encode(event: &Event, out: &mut impl Write, err: &mut impl Write) -> io::Result<()> {
    let line = match event {
        Event::Verdict(record) => verdict(record),
        Event::Step(step) => step_line(step),
        Event::Refusal(refusal) => refusal_line(refusal),
        Event::Note(note) => format!("{} {}", note.kind.spelling(), note.text),
        Event::Progress(progress) => format!("{} {}", progress.kind().spelling(), progress.text()),
    };
    let line = match event {
        // Its lines are this crate's own, each kept to itself already.
        Event::Verdict(_) | Event::Refusal(_) => line,
        _ => contained(&line),
    };
    let stderr = matches!(event, Event::Refusal(_) | Event::Progress(_))
        || matches!(event, Event::Note(note) if matches!(note.kind, NoteKind::Queue | NoteKind::Lease));
    if stderr {
        writeln!(err, "{line}")
    } else {
        writeln!(out, "{line}")
    }
}

/// The verdict line, then any detail lines beneath it.
fn verdict(record: &VerdictRecord) -> String {
    let mut lines = vec![format!(
        "verdict: exit {} {} — {}",
        record.exit().code(),
        record.exit().name(),
        record.reason()
    )];
    lines.extend(record.lines().iter().cloned());
    let lines: Vec<String> = lines.iter().map(|line| contained(line)).collect();
    lines.join("\n")
}

/// `text` as one event prints it. A page writes much of what a step
/// says: a line of it past the first is indented, so that none begins
/// where an event or the verdict does, and a control, direction or
/// invisible character, which could redraw or reorder the terminal or
/// speak to a reader unseen, is spelled out.
pub(crate) fn contained(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for char in text.chars() {
        match char {
            '\n' => shown.push_str("\n       "),
            '\t' => shown.push(char),
            '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'
            | '\u{1160}'
            | '\u{180b}'..='\u{180f}'
            | '\u{3164}'
            | '\u{ffa0}'
            | '\u{200b}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
            | '\u{e0000}'..='\u{e007f}' => {
                shown.extend(char.escape_unicode());
            }
            _ if char.is_control() => shown.extend(char.escape_default()),
            _ => shown.push(char),
        }
    }
    shown
}

/// A refusal is a document diagnostic: the compiler-style line.
fn refusal_line(refusal: &Refusal) -> String {
    let mut line = format!(
        "{}:{}:{}: {} {}",
        refusal.source, refusal.line, refusal.column, refusal.code, refusal.message
    );
    for note in &refusal.notes {
        line.push_str("\n  note: ");
        line.push_str(note);
    }
    line
}

/// A list of records as aligned columns, a line per record under one of
/// field names; `None` for any other value.
fn table(value: &crate::event::Value) -> Option<String> {
    use crate::event::Value;
    let Value::List(items) = value else {
        return None;
    };
    let mut rows: Vec<Vec<String>> = Vec::new();
    for item in items {
        let Value::Map(fields) = item else {
            return None;
        };
        if rows.is_empty() {
            rows.push(fields.iter().map(|(name, _)| name.clone()).collect());
        }
        rows.push(
            fields
                .iter()
                .map(|(_, cell)| match cell {
                    Value::Str(text) => text.split_whitespace().collect::<Vec<_>>().join(" "),
                    other => crate::json::encode_value(other),
                })
                .collect(),
        );
    }
    let mut widths: Vec<usize> = Vec::new();
    for row in &rows {
        for (at, cell) in row.iter().enumerate() {
            let wide = cell.chars().count();
            match widths.get_mut(at) {
                Some(width) => *width = wide.max(*width),
                None => widths.push(wide),
            }
        }
    }
    rows.first()?;
    Some(
        rows.iter()
            .map(|row| {
                let line: String = row
                    .iter()
                    .zip(&widths)
                    .map(|(cell, width)| format!("  {cell:width$}"))
                    .collect();
                format!("\n       {}", line.trim_end())
            })
            .collect(),
    )
}

/// What a step saw, and beside it what its check asked for.
pub(crate) fn judged(step: &crate::outcome::Step) -> Option<String> {
    let observed = step.observed_shown()?;
    Some(match &step.detail().expected {
        // A step that ended in error says itself what it waited for.
        Some(expected) if step.status() != Status::Error => {
            let wanted = expected.shown();
            if unseen(&observed, &wanted) {
                format!("{} {} {}", quoted(&observed), expected.op, quoted(&wanted))
            } else {
                format!("{observed} {} {wanted}", expected.op)
            }
        }
        _ => observed.into_owned(),
    })
}

/// Whether what tells two values apart is nothing a reader sees: one is
/// empty or begins or ends in space, they differ in space alone, or one
/// holds a space or an accent of another kind than the other.
fn unseen(left: &str, right: &str) -> bool {
    let bare = |text: &str| text.is_empty() || text.trim() != text;
    let words = |text: &str| {
        text.split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let odd = |text: &str| text.contains(odd);
    bare(left)
        || bare(right)
        || (left != right && words(left) == words(right))
        || odd(left) != odd(right)
}

/// A space that looks like the plain one, or an accent written apart from
/// its letter.
fn odd(char: char) -> bool {
    (char.is_whitespace() && !char.is_ascii()) || ('\u{300}'..='\u{36f}').contains(&char)
}

/// `text` in quotes, its spaces but the plain one spelled out, and the
/// accents apart from their letters.
fn quoted(text: &str) -> String {
    let mut shown = String::with_capacity(text.len() + 2);
    shown.push('"');
    for char in text.chars() {
        match char {
            ' ' => shown.push(char),
            '"' | '\\' => shown.extend(['\\', char]),
            '\n' => shown.push_str("\\n"),
            '\t' => shown.push_str("\\t"),
            '\r' => shown.push_str("\\r"),
            _ if char.is_whitespace() || odd(char) => {
                shown.push_str(&format!("\\u{{{:x}}}", u32::from(char)))
            }
            _ => shown.push(char),
        }
    }
    shown.push('"');
    shown
}

/// One step at text width. The column is six wide; the closing
/// `::`-separated segments tell what the step saw.
fn step_line(step: &crate::outcome::Step) -> String {
    let detail = step.detail();
    let status = step.status();
    let path = if detail.path.is_empty() {
        format!("step/{}", step.seq())
    } else {
        detail.path.clone()
    };

    // A completed capture prints as the `·` line; `show=` is
    // presentation of this one field in this one encoding only.
    if let (Status::Ok, Some(capture)) = (status, &detail.capture) {
        let value = match detail.show.unwrap_or(Show::Value) {
            Show::None => String::new(),
            show => match (show, &capture.inline) {
                // The value itself, where the preview is a line of it.
                (Show::Json, Some(value)) => format!(" = {}", crate::json::encode_value(value)),
                (Show::Table, Some(value)) if table(value).is_some() => {
                    format!(" ={}", table(value).unwrap_or_default())
                }
                _ => format!(
                    " = {}",
                    shown_value(show, detail.observed.as_deref().unwrap_or(""))
                ),
            },
        };
        let cut = match (detail.observed_truncated, detail.artifacts.first()) {
            (true, Some(file)) => format!(" … [{} {} bytes]", file.rel, file.bytes),
            _ => String::new(),
        };
        return format!("{:6} {path} {}{value}{cut}", "·", capture.name);
    }

    let subject = detail.label.clone().unwrap_or_else(|| detail.node.clone());
    let mut segments: Vec<String> = Vec::new();
    if let Some(code) = step.code() {
        segments.push(code.spelling().to_owned());
    }
    segments.extend(judged(step));
    let elisions = step.elisions();
    if !elisions.is_empty() {
        let list: Vec<&str> = elisions
            .iter()
            .map(crate::record::Elision::spelling)
            .collect();
        segments.push(format!("(elided: {})", list.join(", ")));
    }
    let tail = segments
        .iter()
        .map(|segment| format!(" :: {segment}"))
        .collect::<String>();
    format!("{:6} {path} {subject}{tail}", status.spelling())
}
