//! The emitter pipeline: every event passes redaction, then the level
//! filter, then one encoder. The order is fixed here.

use std::io::{self, Write};

use crate::event::{Event, Format, Level, NoteKind};
use crate::secrets::{self, Secrets};

/// Writes the chosen encoding at the chosen level.
pub struct Emitter<O: Write, E: Write> {
    format: Format,
    level: Level,
    out: O,
    err: E,
    /// The secrets the run bound; the funnel redacts every event against
    /// them before anything else sees it.
    secrets: Secrets,
    /// The events the json document still has to carry.
    retained: Vec<Event>,
    /// The verdict, held until the stream closes.
    verdict: Option<Event>,
}

impl<O: Write, E: Write> Emitter<O, E> {
    pub fn new(format: Format, level: Level, out: O, err: E, secrets: Secrets) -> Self {
        Self {
            format,
            level,
            out,
            err,
            secrets,
            retained: Vec::new(),
            verdict: None,
        }
    }

    /// Run one event through the pipeline. The verdict is held back;
    /// `finish` writes it, and nothing may follow it. An event that
    /// redaction cannot clean is never written: the error carries
    /// [`crate::RedactionFailed`], which the caller reports as infra.
    pub fn emit(&mut self, mut event: Event) -> io::Result<()> {
        secrets::redact_event(&mut event, &self.secrets).map_err(io::Error::other)?;
        if !self.level.admits(event.grade()) {
            return Ok(());
        }
        if matches!(event, Event::Verdict(_)) {
            if self.verdict.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the stream already closed with a verdict",
                ));
            }
            self.verdict = Some(event);
            return Ok(());
        }
        if self.verdict.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an event followed the verdict",
            ));
        }
        match self.format {
            Format::Text => crate::text::encode(&event, &mut self.out, &mut self.err),
            Format::Ndjson => {
                let object = crate::json::event_object(&event);
                writeln!(self.out, "{object}")
            }
            Format::Json => {
                // The json document is written once at the end; queue
                // and lease events are live-only, never retained.
                if !drops_live_only(&event) {
                    self.retained.push(event);
                }
                Ok(())
            }
        }
    }

    /// Close the stream with the held verdict. The json encoding
    /// writes its whole document here.
    pub fn finish(mut self) -> io::Result<()> {
        let verdict = self.verdict.take().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the stream closed without a verdict",
            )
        })?;
        if self.format == Format::Json {
            let document = crate::json::document(&verdict, &self.retained);
            writeln!(self.out, "{document}")?;
        } else if self.format == Format::Ndjson {
            let object = crate::json::event_object(&verdict);
            writeln!(self.out, "{object}")?;
        } else {
            crate::text::encode(&verdict, &mut self.out, &mut self.err)?;
        }
        self.out.flush()
    }
}

fn drops_live_only(event: &Event) -> bool {
    matches!(event, Event::Note(note) if matches!(note.kind, NoteKind::Queue | NoteKind::Lease))
}
