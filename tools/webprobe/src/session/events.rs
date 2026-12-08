//! The events the session writes: one NDJSON line each, framed with
//! the protocol version, a per-session sequence number and the command
//! id the event belongs to.

use std::io::{self, Write};

use serde_json::{Value, json};
use webprobe_report::{Event, SecretVault};

/// The session's stdout wire. Every line is flushed when written: the
/// client reads `hello` and `ready` before it speaks again. A broken
/// pipe stops the writes and is reported, never retried.
pub(super) struct Wire {
    seq: u64,
    broken: Option<String>,
}

impl Wire {
    pub(super) fn new() -> Self {
        Self {
            seq: 0,
            broken: None,
        }
    }

    /// Why the wire stopped, once it has.
    pub(super) fn broken(&self) -> Option<&str> {
        self.broken.as_deref()
    }

    /// One event: `kind` names its type, `id` the command it belongs
    /// to (`None` for the session's own events), `body` the payload
    /// fields. The payload is encoded before the framing so the two
    /// never interleave mid-line.
    pub(super) fn event(
        &mut self,
        kind: &str,
        id: Option<&str>,
        body: Value,
        _vault: &SecretVault,
    ) -> io::Result<()> {
        if self.broken.is_some() {
            return Err(io::Error::other("the wire is already broken"));
        }
        self.seq += 1;
        let mut framed = json!({
            "v": 1,
            "seq": self.seq,
            "type": kind,
            "id": id,
        });
        if let (Some(target), Some(object)) = (framed.as_object_mut(), body.as_object()) {
            for (name, value) in object {
                if name != "v" && name != "seq" && name != "type" && name != "id" {
                    target.insert(name.clone(), value.clone());
                }
            }
        }
        let mut line = serde_json::to_string(&framed)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        line.push('\n');
        let stdout = io::stdout();
        let mut locked = stdout.lock();
        let written = locked
            .write_all(line.as_bytes())
            .and_then(|()| locked.flush());
        if let Err(error) = written {
            let said = error.to_string();
            self.broken = Some(said.clone());
            return Err(io::Error::other(said));
        }
        Ok(())
    }

    /// One step record, verbatim as the report encodes it, its path
    /// prefixed with the command that ran it.
    /// The wire number the event was written under, `None` when nothing
    /// was written (a failed scrub, an unreadable record, a broken wire).
    pub(super) fn step(
        &mut self,
        id: &str,
        step: &webprobe_report::Step,
        vault: &SecretVault,
    ) -> Option<u64> {
        let mut event = Event::step(step.clone());
        if vault.scrub(&mut event).is_err() {
            // A failed scrub never reaches the wire; the run tree's
            // own record says what happened.
            return None;
        }
        let bare = webprobe_report::bare_object(&event);
        let Ok(mut value) = serde_json::from_str::<Value>(&bare) else {
            return None;
        };
        if let Some(path) = value.get("path").and_then(Value::as_str) {
            let prefixed = format!("cmd:{id}/{path}");
            value["path"] = json!(prefixed);
        }
        self.event("step", Some(id), value, vault)
            .ok()
            .map(|()| self.seq)
    }

    /// One of the note kinds the wire carries: queue, lease, class and
    /// flow. The trace-only kinds stay on the run tree.
    pub(super) fn note(&mut self, event: &Event, vault: &SecretVault) {
        let kind = match event {
            Event::Note(note) => note.kind,
            Event::Progress(progress) => match progress.kind() {
                webprobe_report::Kind::Lease => webprobe_report::NoteKind::Lease,
                _ => webprobe_report::NoteKind::Queue,
            },
            _ => return,
        };
        let spelling = match kind {
            webprobe_report::NoteKind::Queue
            | webprobe_report::NoteKind::Lease
            | webprobe_report::NoteKind::Class
            | webprobe_report::NoteKind::Flow => kind.spelling(),
            _ => return,
        };
        let mut event = event.clone();
        if vault.scrub(&mut event).is_err() {
            return;
        }
        let bare = webprobe_report::bare_object(&event);
        let Ok(value) = serde_json::from_str::<Value>(&bare) else {
            return;
        };
        let _ = self.event(spelling, None, value, vault);
    }
}
