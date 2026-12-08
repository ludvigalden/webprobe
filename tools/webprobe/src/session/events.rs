//! The events the session writes: one NDJSON line each, framed with
//! the protocol version, a per-session sequence number and the command
//! id the event belongs to.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use webprobe_report::{Event, SecretVault};

/// The session's stdout wire. Every line is flushed when written: the
/// client reads `hello` and `ready` before it speaks again. A broken
/// pipe stops the writes and is reported, never retried.
pub(super) struct Wire {
    seq: u64,
    broken: Option<String>,
    tee: Tee,
}

/// The transcript: every line the wire wrote, redacted against the
/// vault as it stood when the line was written, appended and flushed
/// per line to `session/wire.ndjson` in the run tree. It is the record
/// of what left the process, and what a later-bound secret is counted
/// against.
#[derive(Default)]
struct Tee {
    path: Option<PathBuf>,
    file: Option<File>,
    /// Lines written before the run tree existed.
    pending: Vec<String>,
    /// Why the transcript could not be kept, by code: the command in
    /// hand ends as infrastructure.
    failed: Option<String>,
}

/// Redact every string leaf of `value` in place; whether any changed.
fn redact_json(vault: &SecretVault, value: &mut Value) -> Result<bool, ()> {
    match value {
        Value::String(text) => {
            let before = text.clone();
            vault.redact(text).map_err(|_| ())?;
            Ok(*text != before)
        }
        Value::Array(items) => {
            let mut changed = false;
            for item in items {
                changed |= redact_json(vault, item)?;
            }
            Ok(changed)
        }
        Value::Object(map) => {
            let mut changed = false;
            for (_, item) in map.iter_mut() {
                changed |= redact_json(vault, item)?;
            }
            Ok(changed)
        }
        _ => Ok(false),
    }
}

/// A private file at `path`, opened for appending; a symlink there is
/// refused.
fn open_append(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(path)
}

impl Wire {
    pub(super) fn new() -> Self {
        Self {
            seq: 0,
            broken: None,
            tee: Tee::default(),
        }
    }

    /// Start keeping the transcript at `path`, the lines written so far
    /// first.
    pub(super) fn attach(&mut self, path: PathBuf) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        let mut file = open_append(&path)?;
        for line in std::mem::take(&mut self.tee.pending) {
            file.write_all(line.as_bytes())?;
        }
        file.flush()?;
        self.tee.path = Some(path);
        self.tee.file = Some(file);
        Ok(())
    }

    /// Why the transcript failed since the last call, as
    /// `<code>: <detail>`.
    pub(super) fn take_failure(&mut self) -> Option<String> {
        self.tee.failed.take()
    }

    /// Count the transcript lines that hold a form of a secret bound
    /// since they were written, and rewrite the transcript with those
    /// forms redacted (a temp file renamed over it), so no line is
    /// counted twice. The transcript streams line by line. `verify`
    /// also reads every rewritten line back for secret bytes.
    pub(super) fn rescrub(&mut self, vault: &SecretVault, verify: bool) -> Result<u32, String> {
        let Some(path) = self.tee.path.clone() else {
            return Ok(0);
        };
        let io = |error: io::Error| format!("persistence-failed: {}: {error}", path.display());
        let temp = path.with_extension("ndjson.tmp");
        let _ = fs::remove_file(&temp);
        let reader = BufReader::new(File::open(&path).map_err(io)?);
        let mut out = BufWriter::new(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .mode(0o600)
                .open(&temp)
                .map_err(io)?,
        );
        let mut hits = 0;
        for line in reader.lines() {
            let line = line.map_err(io)?;
            let (text, changed) = match serde_json::from_str::<Value>(&line) {
                Ok(mut value) => {
                    let changed = redact_json(vault, &mut value).map_err(|()| {
                        "redaction-failed: secret bytes survived redaction in the wire transcript"
                            .to_owned()
                    })?;
                    if changed {
                        (value.to_string(), true)
                    } else {
                        (line, false)
                    }
                }
                Err(_) => {
                    let mut text = line.clone();
                    vault.redact(&mut text).map_err(|_| {
                        "redaction-failed: secret bytes survived redaction in the wire transcript"
                            .to_owned()
                    })?;
                    let changed = text != line;
                    (text, changed)
                }
            };
            if verify && vault.found_in(text.as_bytes()) {
                return Err(
                    "redaction-failed: secret bytes survived redaction in the wire transcript"
                        .to_owned(),
                );
            }
            hits += u32::from(changed);
            out.write_all(text.as_bytes()).map_err(io)?;
            out.write_all(b"\n").map_err(io)?;
        }
        out.flush().map_err(io)?;
        out.get_ref().sync_all().map_err(io)?;
        drop(out);
        self.tee.file = None;
        fs::rename(&temp, &path).map_err(io)?;
        self.tee.file = Some(open_append(&path).map_err(io)?);
        Ok(hits)
    }

    /// The transcript's copy of a line: redacted as of now.
    fn tee_prepare(&mut self, framed: &Value, vault: &SecretVault) -> Result<String, ()> {
        let mut copy = framed.clone();
        if redact_json(vault, &mut copy).is_err() {
            self.tee.failed = Some(
                "redaction-failed: secret bytes survived redaction in the wire transcript"
                    .to_owned(),
            );
            return Err(());
        }
        let mut line = copy.to_string();
        line.push('\n');
        Ok(line)
    }

    /// Append a line the wire wrote to the transcript.
    fn tee_write(&mut self, line: String) {
        match self.tee.file.as_mut() {
            Some(file) => {
                if let Err(error) = file.write_all(line.as_bytes()).and_then(|()| file.flush()) {
                    self.tee.failed = Some(format!("persistence-failed: wire transcript: {error}"));
                }
            }
            None => self.tee.pending.push(line),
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
        vault: &SecretVault,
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
        // The transcript's copy is redacted before anything is written;
        // a form that survives stops the line.
        let kept = self
            .tee_prepare(&framed, vault)
            .map_err(|()| io::Error::other("secret bytes survived redaction on the wire"))?;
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
        self.tee_write(kept);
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
