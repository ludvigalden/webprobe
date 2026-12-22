//! The emitter pipeline: every event passes redaction, then the level
//! filter, then one encoder. The order is fixed here.

use std::io::{self, Write};

use crate::event::{Event, Format, Level, NoteKind};
use crate::secrets::SecretVault;

/// Writes the chosen encoding at the chosen level, and, when recording
/// is on, the same events at trace level for the run tree.
pub struct Emitter<O: Write, E: Write> {
    format: Format,
    level: Level,
    out: O,
    err: E,
    /// The secrets the run bound, shared with everything that binds
    /// them; the funnel redacts every event against them before
    /// anything else sees it.
    secrets: SecretVault,
    /// The events the json document still has to carry.
    retained: Vec<Event>,
    /// The verdict, held until the stream closes.
    verdict: Option<Event>,
    /// The same stream, encoded at trace level for the run tree.
    record: Option<Record>,
    /// The capture manifest a caller holds itself, for a record whose
    /// verdict carries no summary: a session's, whose commands each
    /// ran their own run.
    manifest: Option<Vec<crate::summary::CaptureEntry>>,
}

/// The recorded stream's buffers: the trace-level ndjson lines and the
/// events the result document carries. The verdict is rendered into a
/// copy by [`Emitter::records`], never stored here, so a caller that
/// amends its verdict can re-render.
struct Record {
    /// Every event at trace level, encoded when the record is rendered,
    /// so a late withholding reaches the lines too.
    events: Vec<Event>,
    retained: Vec<Event>,
}

/// One run's recorded files, each the encoding's own bytes at trace
/// level: `events.ndjson` and `result.json`.
#[derive(Clone, Debug)]
pub struct Recorded {
    pub events: Vec<u8>,
    pub result: Vec<u8>,
    /// `captures.ndjson`: the capture manifest, one element per line.
    pub captures: Vec<u8>,
}

impl<O: Write, E: Write> Emitter<O, E> {
    pub fn new(
        format: Format,
        level: Level,
        out: O,
        err: E,
        secrets: impl Into<SecretVault>,
    ) -> Self {
        Self {
            format,
            level,
            out,
            err,
            secrets: secrets.into(),
            retained: Vec::new(),
            verdict: None,
            record: None,
            manifest: None,
        }
    }

    /// Tee every event to a trace-level record the run tree persists.
    /// The record is the emitter's own encoding, not a second one, and
    /// it ignores the caller's format and level.
    pub fn recording(mut self) -> Self {
        self.record = Some(Record {
            events: Vec::new(),
            retained: Vec::new(),
        });
        self
    }

    /// The capture manifest `captures.ndjson` holds, in place of the
    /// verdict summary's.
    pub fn set_manifest(&mut self, entries: Vec<crate::summary::CaptureEntry>) {
        self.manifest = Some(entries);
    }

    /// The events recorded so far, at trace level.
    pub fn recorded(&self) -> &[Event] {
        self.record.as_ref().map_or(&[], |record| &record.events)
    }

    /// Withhold the capture file `rel` from every recorded step that
    /// names it: a read-back that found a secret in a file an earlier
    /// command saved. Lines already streamed elsewhere cannot be recalled.
    pub fn withhold(&mut self, rel: &str) {
        if let Some(record) = &mut self.record {
            for event in record.events.iter_mut().chain(record.retained.iter_mut()) {
                if let Event::Step(step) = event {
                    step.withhold(rel);
                }
            }
        }
    }

    /// Run one event through the pipeline. The verdict is held back;
    /// `finish` writes it, and nothing may follow it. An event that
    /// redaction cannot clean is never written: the error carries
    /// [`crate::RedactionFailed`], which the caller reports as infra.
    pub fn emit(&mut self, mut event: Event) -> io::Result<()> {
        self.secrets.scrub(&mut event).map_err(io::Error::other)?;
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
        if let Some(record) = &mut self.record
            && Level::Trace.admits(event.grade())
        {
            record.events.push(event.clone());
            if !drops_live_only(&event) {
                record.retained.push(event.clone());
            }
        }
        if !self.level.admits(event.grade()) {
            return Ok(());
        }
        match self.format {
            Format::Text => self.text(|out, err| crate::text::encode(&event, out, err)),
            Format::Ndjson => {
                let line = self.seal(&crate::json::ndjson_line(&event))?;
                self.out.write_all(&line)
            }
            Format::Json => {
                // The json document is written once at the end; queue
                // and lease events are live-only, never retained.
                if !drops_live_only(&event) {
                    self.retained.push(event);
                }
                Ok(())
            }
            // The agent summary object closes the stream, so the events
            // it aggregates are held here, not streamed as the verdict.
            Format::Agent => {
                if crate::agent::retains(&event) {
                    self.retained.push(event.clone());
                }
                self.text(|out, err| crate::agent::encode(&event, out, err))
            }
        }
    }

    /// Render the recorded files against one verdict: the trace-level
    /// ndjson stream closed with it and the result document carrying it.
    /// Callable again with an amended verdict; the buffers it reads hold
    /// only the events before the verdict.
    pub fn records(&mut self, verdict: Event) -> io::Result<Recorded> {
        let Some(record) = &self.record else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the emitter records nothing",
            ));
        };
        let mut verdict = verdict;
        self.secrets.scrub(&mut verdict).map_err(io::Error::other)?;
        // A secret bound after an event was recorded must not survive in
        // it: every stored event is scrubbed against the vault as it
        // stands now, before it is encoded, and a failure ends the render.
        let mut stored = record.events.clone();
        let mut retained = record.retained.clone();
        for event in stored.iter_mut().chain(retained.iter_mut()) {
            self.secrets.scrub(event).map_err(io::Error::other)?;
        }
        let mut events: Vec<u8> = stored.iter().flat_map(crate::json::ndjson_line).collect();
        events.extend_from_slice(&crate::json::ndjson_line(&verdict));
        let result = crate::json::document_bytes(&verdict, &retained);
        // A number that is a secret's whole literal is written as its
        // marker, as on the session wire, and what is about to be
        // written is what is read back: no secret may remain in any
        // of the files.
        let events = self.seal(&events)?;
        let result = self.seal(&result)?;
        let captures = match (&self.manifest, &verdict) {
            (Some(entries), _) => {
                let mut entries = entries.clone();
                self.secrets
                    .scrub_captures(&mut entries)
                    .map_err(io::Error::other)?;
                crate::json::captures_ndjson(&entries)
            }
            (None, Event::Verdict(record)) => crate::json::captures_ndjson(
                record
                    .summary()
                    .map_or(&[][..], |summary| summary.captures.as_slice()),
            ),
            _ => Vec::new(),
        };
        let captures = self.seal(&captures)?;
        Ok(Recorded {
            events,
            result,
            captures,
        })
    }

    /// Write text lines (the text and agent encodings): rendered, then
    /// scrubbed as one string against the secrets as they stand, a
    /// figure in a line included, and refused when a form survives.
    fn text(
        &mut self,
        render: impl FnOnce(&mut Vec<u8>, &mut Vec<u8>) -> io::Result<()>,
    ) -> io::Result<()> {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        render(&mut out, &mut err)?;
        for (bytes, to) in [(out, true), (err, false)] {
            if bytes.is_empty() {
                continue;
            }
            let mut text = String::from_utf8_lossy(&bytes).into_owned();
            self.secrets
                .redact_marked(&mut text)
                .map_err(io::Error::other)?;
            if to {
                self.out.write_all(text.as_bytes())?;
            } else {
                self.err.write_all(text.as_bytes())?;
            }
        }
        Ok(())
    }

    /// The encoded JSON of one record with its numbers and strings
    /// redacted and read back; an error is a redaction failure.
    fn seal(&self, json: &[u8]) -> io::Result<Vec<u8>> {
        self.secrets.seal_json(json).map_err(io::Error::other)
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
            let document = crate::json::document_bytes(&verdict, &self.retained);
            let document = self.seal(&document)?;
            self.out.write_all(&document)?;
        } else if self.format == Format::Ndjson {
            let line = crate::json::ndjson_line(&verdict);
            let line = self.seal(&line)?;
            self.out.write_all(&line)?;
        } else if self.format == Format::Agent {
            let line = crate::agent::summary_line(&verdict, &self.retained);
            let mut line = self.seal(line.as_bytes())?;
            line.push(b'\n');
            self.out.write_all(&line)?;
        } else {
            self.text(|out, err| crate::text::encode(&verdict, out, err))?;
        }
        self.out.flush()
    }
}

fn drops_live_only(event: &Event) -> bool {
    matches!(event, Event::Progress(_))
        || matches!(event, Event::Note(note) if matches!(note.kind, NoteKind::Queue | NoteKind::Lease))
}
